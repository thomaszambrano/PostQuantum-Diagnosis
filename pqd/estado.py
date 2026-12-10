"""Estado de una revisión, guardado para comparar con el mes siguiente.

Segunda mitad del issue #16. `indicador.comparar` compara niveles
poscuánticos; esto compara hallazgos: que aparezca un `cert_vencido`, que
deje de aparecer un `cert_hash_roto_en_la_cadena`, que una severidad cambie.

El estado es una foto de lo que la revisión informó, no de lo que el host es.
La diferencia importa en cada decisión de este módulo, y se concreta en tres
reglas:

1. **Un hallazgo que desaparece no está resuelto.** Está ausente. Si este mes
   el host no se pudo leer, su ausencia no dice nada: el hallazgo puede
   seguir ahí entero. Solo se llama resuelto cuando el host respondió y aun
   así el hallazgo no apareció. Es la misma trampa que `indicador` arregló
   con los niveles, y aquí es peor: "resuelto" es una afirmación sobre el
   trabajo del cliente, no sobre una medición.
2. **Un hallazgo que aparece no siempre es nuevo.** Si el mes pasado no se
   pudo leer el host, lo único que se sabe es que esta es la primera revisión
   que lo vio; puede llevar años ahí. Decirle al cliente que algo "apareció"
   insinúa un cambio reciente en su infraestructura.
3. **El producto también cambia entre dos meses.** Si las dos revisiones
   salieron de versiones distintas de `pqd`, una diferencia puede venir del
   escáner y no del host. Pasó en este mismo repositorio: un escáner que
   antes no miraba los certificados intermedios empezó a mirarlos, y todos
   los hallazgos de la cadena "aparecieron" el mismo mes sin que nadie
   tocara un servidor. La comparación lo dice en vez de ocultarlo.

Lo que este módulo no hace: decir que un host mejoró. Cuenta qué cambió en lo
observado, con la evidencia de las dos revisiones a la vista.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from . import __version__
from .evidencia import SEVERIDADES, Hallazgo
from .revision import RevisionDeHost
from .revision import hallazgos as hallazgos_de_revision

CLASES_DE_HALLAZGO = (
    "aparecio",
    "resuelto",
    "persiste",
    "cambio_de_severidad",
    "sin_dato",
    "primera_lectura",
)

CLASES_DE_HOST = ("host_nuevo", "host_retirado")


@dataclass(frozen=True)
class HallazgoRegistrado:
    """Lo que hace falta de un hallazgo para compararlo con el del mes pasado.

    No guarda `detalle` ni `recomendacion`: el texto se redacta en el informe
    y cambia cuando se mejora la redacción, así que compararlo produciría
    cambios que no son cambios. La evidencia sí, porque es lo que permite
    volver a la salida cruda de cada mes.
    """

    clave: str
    severidad: str
    titulo: str
    evidencia: str

    def __post_init__(self) -> None:
        if self.severidad not in SEVERIDADES:
            raise ValueError(f"severidad desconocida: {self.severidad!r}")

    @property
    def orden(self) -> int:
        return SEVERIDADES.index(self.severidad)

    @classmethod
    def desde(cls, h: Hallazgo) -> HallazgoRegistrado:
        return cls(
            clave=h.clave,
            severidad=h.severidad,
            titulo=h.titulo,
            evidencia=h.evidencia,
        )

    def como_dict(self) -> dict[str, Any]:
        return {
            "clave": self.clave,
            "severidad": self.severidad,
            "titulo": self.titulo,
            "evidencia": self.evidencia,
        }


@dataclass(frozen=True)
class EstadoHost:
    objetivo: str
    legible: bool
    evidencia: str
    hallazgos: tuple[HallazgoRegistrado, ...] = ()

    def __post_init__(self) -> None:
        if not self.evidencia:
            raise ValueError(
                f"el estado de {self.objetivo!r} no tiene evidencia; sin ella "
                "no se puede comparar nada"
            )

    @property
    def claves(self) -> dict[str, HallazgoRegistrado]:
        return {h.clave: h for h in self.hallazgos}

    @classmethod
    def desde_revision(
        cls, r: RevisionDeHost, *, hoy: date | None = None
    ) -> EstadoHost:
        return cls(
            objetivo=r.objetivo,
            legible=r.alcanzable,
            evidencia=r.evidencia,
            hallazgos=tuple(
                HallazgoRegistrado.desde(h) for h in hallazgos_de_revision(r, hoy=hoy)
            ),
        )

    def como_dict(self) -> dict[str, Any]:
        return {
            "objetivo": self.objetivo,
            "legible": self.legible,
            "evidencia": self.evidencia,
            "hallazgos": [h.como_dict() for h in self.hallazgos],
        }


@dataclass(frozen=True)
class Estado:
    """La foto de una revisión completa, lista para ir a disco."""

    cliente: str
    momento: str
    version: str
    hosts: tuple[EstadoHost, ...]

    @classmethod
    def desde_revisiones(
        cls,
        cliente: str,
        revisiones: Iterable[RevisionDeHost],
        *,
        hoy: date | None = None,
        momento: str | None = None,
    ) -> Estado:
        return cls(
            cliente=cliente,
            momento=momento or datetime.now(timezone.utc).isoformat(timespec="seconds"),
            version=__version__,
            hosts=tuple(
                sorted(
                    (EstadoHost.desde_revision(r, hoy=hoy) for r in revisiones),
                    key=lambda h: h.objetivo,
                )
            ),
        )

    @property
    def por_objetivo(self) -> dict[str, EstadoHost]:
        return {h.objetivo: h for h in self.hosts}

    @property
    def legibles(self) -> tuple[EstadoHost, ...]:
        return tuple(h for h in self.hosts if h.legible)

    def como_dict(self) -> dict[str, Any]:
        return {
            "cliente": self.cliente,
            "momento": self.momento,
            "version": self.version,
            "hosts": [h.como_dict() for h in self.hosts],
        }

    def guardar(self, ruta: Path | str) -> Path:
        ruta = Path(ruta)
        ruta.parent.mkdir(parents=True, exist_ok=True)
        ruta.write_text(
            json.dumps(self.como_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return ruta

    @classmethod
    def cargar(cls, ruta: Path | str) -> Estado:
        d = json.loads(Path(ruta).read_text(encoding="utf-8"))
        return cls(
            cliente=d["cliente"],
            momento=d["momento"],
            version=d["version"],
            hosts=tuple(
                EstadoHost(
                    objetivo=h["objetivo"],
                    legible=h["legible"],
                    evidencia=h["evidencia"],
                    hallazgos=tuple(
                        HallazgoRegistrado(**x) for x in h.get("hallazgos", ())
                    ),
                )
                for h in d["hosts"]
            ),
        )


@dataclass(frozen=True)
class CambioDeHallazgo:
    objetivo: str
    clave: str
    clase: str
    severidad_anterior: str | None
    severidad_actual: str | None
    titulo: str
    evidencia_anterior: str | None
    evidencia_actual: str | None

    def __post_init__(self) -> None:
        if self.clase not in CLASES_DE_HALLAZGO:
            raise ValueError(f"clase de cambio desconocida: {self.clase!r}")

    @property
    def descripcion(self) -> str:
        o, t = self.objetivo, self.titulo
        if self.clase == "aparecio":
            return f"{o}: apareció — {t}"
        if self.clase == "resuelto":
            return (
                f"{o}: ya no aparece — {t}. El host respondió esta vez, así "
                "que la ausencia es un dato."
            )
        if self.clase == "persiste":
            return f"{o}: sigue — {t}"
        if self.clase == "cambio_de_severidad":
            return (
                f"{o}: {t} pasó de {self.severidad_anterior} a "
                f"{self.severidad_actual}"
            )
        if self.clase == "sin_dato":
            return (
                f"{o}: no se pudo comprobar si sigue — {t}. El host no "
                "respondió esta vez; no se afirma que esté resuelto."
            )
        return (
            f"{o}: {t}. Es la primera revisión que pudo leer este host, así "
            "que no se sabe si ya estaba antes."
        )


@dataclass(frozen=True)
class CambioDeHost:
    objetivo: str
    clase: str

    def __post_init__(self) -> None:
        if self.clase not in CLASES_DE_HOST:
            raise ValueError(f"clase de cambio desconocida: {self.clase!r}")

    @property
    def descripcion(self) -> str:
        if self.clase == "host_nuevo":
            return f"{self.objetivo}: host nuevo en esta revisión"
        return f"{self.objetivo}: ya no está en esta revisión"


@dataclass(frozen=True)
class ComparacionDeEstados:
    anterior: Estado
    actual: Estado
    cambios: tuple[CambioDeHallazgo, ...]
    cambios_de_host: tuple[CambioDeHost, ...]

    def _clase(self, clase: str) -> tuple[CambioDeHallazgo, ...]:
        return tuple(c for c in self.cambios if c.clase == clase)

    @property
    def aparecidos(self) -> tuple[CambioDeHallazgo, ...]:
        return self._clase("aparecio")

    @property
    def resueltos(self) -> tuple[CambioDeHallazgo, ...]:
        return self._clase("resuelto")

    @property
    def persistentes(self) -> tuple[CambioDeHallazgo, ...]:
        return self._clase("persiste")

    @property
    def cambios_de_severidad(self) -> tuple[CambioDeHallazgo, ...]:
        return self._clase("cambio_de_severidad")

    @property
    def sin_dato(self) -> tuple[CambioDeHallazgo, ...]:
        return self._clase("sin_dato")

    @property
    def primeras_lecturas(self) -> tuple[CambioDeHallazgo, ...]:
        return self._clase("primera_lectura")

    @property
    def misma_version(self) -> bool:
        return self.anterior.version == self.actual.version

    @property
    def advertencia_de_version(self) -> str | None:
        """Lo que hay que decir cuando el producto cambió entre los dos meses.

        Sin esto, una mejora del escáner se lee en el informe como un cambio
        en la infraestructura del cliente.
        """
        if self.misma_version:
            return None
        return (
            f"Las dos revisiones salieron de versiones distintas de pqd "
            f"({self.anterior.version} y {self.actual.version}). Una "
            "diferencia puede venir del escáner y no del host; conviene "
            "revisar los hallazgos aparecidos contra el cambio de versión "
            "antes de atribuirlos al cliente."
        )

    @property
    def merece_aviso(self) -> bool:
        """Capa de datos para el issue #18.

        Avisa un hallazgo nuevo de severidad media o mayor, una severidad que
        sube, un host nuevo y perder de vista un host que antes se leía. No
        avisa que algo se haya resuelto: es buena noticia, no una alerta.
        """
        graves = [c for c in self.aparecidos if SEVERIDADES.index(c.severidad_actual) >= 2]
        subidas = [
            c
            for c in self.cambios_de_severidad
            if SEVERIDADES.index(c.severidad_actual)
            > SEVERIDADES.index(c.severidad_anterior)
        ]
        return bool(graves or subidas or self.cambios_de_host or self.sin_dato)

    def resumen(self) -> dict[str, Any]:
        return {
            "cliente": self.actual.cliente,
            "momento_anterior": self.anterior.momento,
            "momento_actual": self.actual.momento,
            "misma_version": self.misma_version,
            "advertencia_de_version": self.advertencia_de_version,
            "aparecidos": [c.descripcion for c in self.aparecidos],
            "resueltos": [c.descripcion for c in self.resueltos],
            "cambios_de_severidad": [c.descripcion for c in self.cambios_de_severidad],
            "sin_dato": [c.descripcion for c in self.sin_dato],
            "primeras_lecturas": [c.descripcion for c in self.primeras_lecturas],
            "persistentes": len(self.persistentes),
            "cambios_de_host": [c.descripcion for c in self.cambios_de_host],
            "merece_aviso": self.merece_aviso,
        }


def _cambios_del_host(antes: EstadoHost, ahora: EstadoHost) -> list[CambioDeHallazgo]:
    previos, vigentes = antes.claves, ahora.claves
    salida: list[CambioDeHallazgo] = []

    for clave in sorted(previos.keys() | vigentes.keys()):
        a, b = previos.get(clave), vigentes.get(clave)

        if a is not None and b is not None:
            clase = "persiste" if a.severidad == b.severidad else "cambio_de_severidad"
        elif b is not None:
            # Apareció algo. Si el mes pasado no se pudo leer el host, lo
            # único que se sabe es que esta es la primera revisión que lo vio.
            clase = "aparecio" if antes.legible else "primera_lectura"
        else:
            # Dejó de aparecer. Solo es una ausencia informativa si el host
            # respondió esta vez; si no, el hallazgo puede seguir ahí entero.
            clase = "resuelto" if ahora.legible else "sin_dato"

        referencia = b or a
        salida.append(
            CambioDeHallazgo(
                objetivo=ahora.objetivo,
                clave=clave,
                clase=clase,
                severidad_anterior=a.severidad if a else None,
                severidad_actual=b.severidad if b else None,
                titulo=referencia.titulo,
                evidencia_anterior=a.evidencia if a else None,
                evidencia_actual=b.evidencia if b else None,
            )
        )

    return salida


def comparar(anterior: Estado, actual: Estado) -> ComparacionDeEstados:
    """Compara dos estados host por host y hallazgo por hallazgo.

    Un host que solo está en uno de los dos estados no produce cambios de
    hallazgo: no hay nada que comparar y listar todos sus hallazgos como
    aparecidos o resueltos sería inventar un movimiento. Se informa que el
    host entró o salió de la revisión, y ya.
    """
    previos, vigentes = anterior.por_objetivo, actual.por_objetivo

    cambios: list[CambioDeHallazgo] = []
    de_host: list[CambioDeHost] = []

    for objetivo in sorted(previos.keys() | vigentes.keys()):
        antes, ahora = previos.get(objetivo), vigentes.get(objetivo)
        if antes is None:
            de_host.append(CambioDeHost(objetivo=objetivo, clase="host_nuevo"))
        elif ahora is None:
            de_host.append(CambioDeHost(objetivo=objetivo, clase="host_retirado"))
        else:
            cambios.extend(_cambios_del_host(antes, ahora))

    return ComparacionDeEstados(
        anterior=anterior,
        actual=actual,
        cambios=tuple(cambios),
        cambios_de_host=tuple(de_host),
    )
