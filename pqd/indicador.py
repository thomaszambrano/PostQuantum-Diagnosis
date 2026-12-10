"""Indicador de avance poscuántico.

El doc 03 establece que testssl.sh y ssh-audit no reflejan lo poscuántico en su
nota global y que el indicador hay que calcularlo aparte. Esto es ese cálculo.

Qué mide: la postura poscuántica de lo que se ve desde internet, host por host.
Qué NO mide: la seguridad de la empresa. El doc 00 prohíbe que el producto diga
"está segura", así que aquí no hay una nota global de seguridad ni nada que se
le parezca.

Tres reglas que sostienen la honestidad del indicador:

1. Niveles ordinales en vez de una nota. Cada nivel nombra la acción que
   desbloquea el siguiente, así el indicador se lee como un plan y no como una
   calificación.
2. La firma del certificado no entra en el titular. Ninguna autoridad de
   certificación pública emite certificados poscuánticos todavía, así que
   incluirla haría que todos los clientes puntuaran igual mientras se les
   señala una falla que no pueden corregir. Se informa aparte y entra al
   titular cuando `pq_completo` sea alcanzable.
3. Lo que no se pudo medir se cuenta a la vista. Sacar del denominador los
   hosts no evaluables es la forma más común en que una métrica de cobertura
   miente.
4. En la comparación mes a mes, la ausencia de dato no es un cambio de
   estado. Un host que este mes no respondió no retrocedió, y uno que el mes
   pasado no respondió no mejoró al poder medirse. El delta de avance se
   calcula solo sobre los hosts medidos en los dos meses, porque si no se
   mueve cuando cambia el denominador y el informe anuncia un progreso que
   nadie produjo.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .escaneres.tls import ResultadoTLS, firma_es_pq

# De menos a más avanzado. El orden es una escalera: la acción de cada nivel
# desbloquea el siguiente.
NIVELES = ("no_evaluable", "sin_tls13", "clasico", "hibrido", "pq_completo")

# Desde este nivel se considera que el host ya resiste a un ataque cuántico
# sobre el intercambio de llaves.
NIVEL_RESISTENTE = "hibrido"

ETIQUETAS = {
    "no_evaluable": "No evaluable",
    "sin_tls13": "Sin TLS 1.3",
    "clasico": "Intercambio clásico",
    "hibrido": "Intercambio híbrido",
    "pq_completo": "Híbrido y firma poscuántica",
}

ACCIONES = {
    "no_evaluable": (
        "Repetir la revisión y confirmar con el cliente si el dominio debería "
        "atender HTTPS."
    ),
    "sin_tls13": (
        "Habilitar TLS 1.3. El intercambio de llaves poscuántico solo existe "
        "en TLS 1.3, así que sin esto la migración no es posible."
    ),
    "clasico": (
        "Habilitar un grupo híbrido como X25519MLKEM768 en el servidor o en el "
        "CDN que atiende el dominio."
    ),
    "hibrido": (
        "Mantener. Vigilar que no vuelva a configuración clásica en un cambio "
        "de infraestructura."
    ),
    "pq_completo": "Mantener.",
}

AFIRMACION = (
    "Este indicador describe la postura poscuántica observable desde internet "
    "en la fecha de la revisión, según lo observado en el saludo inicial de "
    "cada conexión. No evalúa la seguridad general de la empresa, ni sus "
    "sistemas internos, ni su código, y no constituye una certificación."
)


def _nivel_de(r: ResultadoTLS) -> str:
    if not r.alcanzable:
        return "no_evaluable"
    if r.protocolo != "TLSv1.3":
        return "sin_tls13"
    if r.clase_pqc in ("hibrido", "pq_puro"):
        firma = r.firma_certificado or r.firma_par
        return "pq_completo" if firma_es_pq(firma) else "hibrido"
    if r.clase_pqc == "clasico":
        return "clasico"
    return "no_evaluable"


@dataclass(frozen=True)
class NivelHost:
    objetivo: str
    nivel: str
    evidencia: str
    protocolo: str | None = None
    grupo: str | None = None
    firma_certificado: str | None = None
    firma_poscuantica: bool = False

    def __post_init__(self) -> None:
        if self.nivel not in NIVELES:
            raise ValueError(f"nivel desconocido: {self.nivel!r}")
        if not self.evidencia:
            raise ValueError(
                f"el nivel de {self.objetivo!r} no tiene evidencia; "
                "el indicador no puede afirmar nada sin ella"
            )

    @property
    def orden(self) -> int:
        return NIVELES.index(self.nivel)

    @property
    def etiqueta(self) -> str:
        return ETIQUETAS[self.nivel]

    @property
    def accion(self) -> str:
        return ACCIONES[self.nivel]

    @property
    def resistente(self) -> bool:
        return self.orden >= NIVELES.index(NIVEL_RESISTENTE)

    @property
    def evaluable(self) -> bool:
        return self.nivel != "no_evaluable"

    def como_dict(self) -> dict[str, Any]:
        return {
            "objetivo": self.objetivo,
            "nivel": self.nivel,
            "evidencia": self.evidencia,
            "protocolo": self.protocolo,
            "grupo": self.grupo,
            "firma_certificado": self.firma_certificado,
            "firma_poscuantica": self.firma_poscuantica,
        }


@dataclass(frozen=True)
class Indicador:
    cliente: str
    momento: str
    hosts: tuple[NivelHost, ...]

    @classmethod
    def desde_resultados(
        cls,
        cliente: str,
        resultados: Iterable[ResultadoTLS],
        *,
        momento: str | None = None,
    ) -> Indicador:
        hosts = tuple(
            NivelHost(
                objetivo=r.objetivo,
                nivel=_nivel_de(r),
                evidencia=r.evidencia,
                protocolo=r.protocolo,
                grupo=r.grupo,
                firma_certificado=r.firma_certificado,
                firma_poscuantica=firma_es_pq(r.firma_certificado or r.firma_par),
            )
            for r in resultados
        )
        return cls(
            cliente=cliente,
            momento=momento
            or datetime.now(timezone.utc).isoformat(timespec="seconds"),
            hosts=tuple(sorted(hosts, key=lambda h: (h.orden, h.objetivo))),
        )

    @property
    def evaluables(self) -> tuple[NivelHost, ...]:
        return tuple(h for h in self.hosts if h.evaluable)

    @property
    def no_evaluables(self) -> tuple[NivelHost, ...]:
        return tuple(h for h in self.hosts if not h.evaluable)

    @property
    def resistentes(self) -> tuple[NivelHost, ...]:
        return tuple(h for h in self.hosts if h.resistente)

    @property
    def avance(self) -> float | None:
        """Porcentaje de hosts evaluables con intercambio resistente.

        Es una cobertura, no una calificación. `None` cuando no se pudo
        evaluar ningún host: devolver 0 ahí sería afirmar algo que no se midió.
        """
        if not self.evaluables:
            return None
        return round(100 * len(self.resistentes) / len(self.evaluables), 1)

    @property
    def reparto(self) -> dict[str, int]:
        return {n: sum(1 for h in self.hosts if h.nivel == n) for n in NIVELES}

    @property
    def proximas_acciones(self) -> list[tuple[str, list[str]]]:
        """Acciones agrupadas, de la más urgente a la menos, con sus hosts."""
        salida = []
        for nivel in ("sin_tls13", "clasico", "no_evaluable"):
            objetivos = [h.objetivo for h in self.hosts if h.nivel == nivel]
            if objetivos:
                salida.append((ACCIONES[nivel], sorted(objetivos)))
        return salida

    def resumen(self) -> dict[str, Any]:
        return {
            "cliente": self.cliente,
            "momento": self.momento,
            "avance": self.avance,
            "hosts_totales": len(self.hosts),
            "hosts_evaluables": len(self.evaluables),
            "hosts_no_evaluables": len(self.no_evaluables),
            "reparto": self.reparto,
            "afirmacion": AFIRMACION,
        }

    def como_dict(self) -> dict[str, Any]:
        return {**self.resumen(), "hosts": [h.como_dict() for h in self.hosts]}

    def guardar(self, ruta: Path | str) -> Path:
        ruta = Path(ruta)
        ruta.parent.mkdir(parents=True, exist_ok=True)
        ruta.write_text(
            json.dumps(self.como_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return ruta

    @classmethod
    def cargar(cls, ruta: Path | str) -> Indicador:
        datos = json.loads(Path(ruta).read_text(encoding="utf-8"))
        return cls(
            cliente=datos["cliente"],
            momento=datos["momento"],
            hosts=tuple(NivelHost(**h) for h in datos["hosts"]),
        )


# Las clases de cambio. Las dos ultimas existen porque `no_evaluable` es el
# nivel mas bajo de la escalera y eso tienta a tratarlo como un escalon mas:
# un host que este mes no respondio parece haber "retrocedido" y uno que el
# mes pasado no respondio parece haber "mejorado". Las dos lecturas son
# falsas. No evaluable no es un estado del host, es la ausencia de dato.
CLASES = (
    "nuevo",
    "desaparecido",
    "mejora",
    "retroceso",
    "sin_cambio",
    "sin_dato",
    "primera_medida",
)


@dataclass(frozen=True)
class CambioHost:
    objetivo: str
    clase: str
    nivel_anterior: str | None
    nivel_actual: str | None

    def __post_init__(self) -> None:
        if self.clase not in CLASES:
            raise ValueError(f"clase de cambio desconocida: {self.clase!r}")

    @property
    def descripcion(self) -> str:
        if self.clase == "nuevo":
            return f"{self.objetivo}: host nuevo en {ETIQUETAS[self.nivel_actual]}"
        if self.clase == "desaparecido":
            return f"{self.objetivo}: ya no responde (antes {ETIQUETAS[self.nivel_anterior]})"
        if self.clase == "sin_cambio":
            return f"{self.objetivo}: sin cambios ({ETIQUETAS[self.nivel_actual]})"
        if self.clase == "sin_dato":
            if self.nivel_anterior == "no_evaluable":
                return f"{self.objetivo}: sigue sin poderse medir"
            return (
                f"{self.objetivo}: este mes no se pudo medir (el mes pasado: "
                f"{ETIQUETAS[self.nivel_anterior]}). No se afirma nada sobre "
                "su estado actual."
            )
        if self.clase == "primera_medida":
            return (
                f"{self.objetivo}: se pudo medir y quedó en "
                f"{ETIQUETAS[self.nivel_actual]}. No es una mejora: el mes "
                "pasado no había dato con el que comparar."
            )
        verbo = "mejoró" if self.clase == "mejora" else "retrocedió"
        return (
            f"{self.objetivo}: {verbo} de {ETIQUETAS[self.nivel_anterior]} "
            f"a {ETIQUETAS[self.nivel_actual]}"
        )


@dataclass(frozen=True)
class Comparacion:
    """Comparación mes a mes. Base de la vigilancia automatizada (Fase 2)."""

    anterior: Indicador
    actual: Indicador
    cambios: tuple[CambioHost, ...]

    @property
    def retrocesos(self) -> tuple[CambioHost, ...]:
        return tuple(c for c in self.cambios if c.clase == "retroceso")

    @property
    def mejoras(self) -> tuple[CambioHost, ...]:
        return tuple(c for c in self.cambios if c.clase == "mejora")

    @property
    def nuevos(self) -> tuple[CambioHost, ...]:
        return tuple(c for c in self.cambios if c.clase == "nuevo")

    @property
    def desaparecidos(self) -> tuple[CambioHost, ...]:
        return tuple(c for c in self.cambios if c.clase == "desaparecido")

    @property
    def sin_dato(self) -> tuple[CambioHost, ...]:
        """Hosts que este mes no se pudieron medir."""
        return tuple(c for c in self.cambios if c.clase == "sin_dato")

    @property
    def primeras_medidas(self) -> tuple[CambioHost, ...]:
        return tuple(c for c in self.cambios if c.clase == "primera_medida")

    @property
    def base_comparable(self) -> tuple[str, ...]:
        """Hosts evaluables en los dos meses: los únicos que admiten un delta.

        Sin esta restricción el avance se mueve porque cambió el denominador.
        Con dos hosts, uno híbrido y uno clásico, el avance es 50%; si al mes
        siguiente el clásico no responde, el avance sube a 100% y el informe
        anuncia treinta y cinco puntos de progreso sin que nadie haya tocado
        un servidor. Es la misma mentira que el docstring del módulo le
        prohíbe al indicador, cometida en la comparación.
        """
        previos = {h.objetivo for h in self.anterior.evaluables}
        vigentes = {h.objetivo for h in self.actual.evaluables}
        return tuple(sorted(previos & vigentes))

    @property
    def fuera_de_comparacion(self) -> tuple[str, ...]:
        """Hosts que aparecen en algún mes pero no en los dos como medibles."""
        todos = {h.objetivo for h in self.anterior.hosts} | {
            h.objetivo for h in self.actual.hosts
        }
        return tuple(sorted(todos - set(self.base_comparable)))

    def _avance_de(self, ind: Indicador) -> float | None:
        base = set(self.base_comparable)
        if not base:
            return None
        hosts = [h for h in ind.hosts if h.objetivo in base]
        return round(100 * sum(1 for h in hosts if h.resistente) / len(hosts), 1)

    @property
    def avance_anterior_comparable(self) -> float | None:
        return self._avance_de(self.anterior)

    @property
    def avance_actual_comparable(self) -> float | None:
        return self._avance_de(self.actual)

    @property
    def delta_avance(self) -> float | None:
        """Cuánto se movió el avance en los hosts medidos los dos meses.

        `None` cuando ningún host se pudo medir en los dos, que es decir que
        no hay delta que calcular. Los porcentajes de cada mes sobre todos sus
        hosts evaluables siguen disponibles en `anterior.avance` y
        `actual.avance`; lo que no se puede es restarlos.
        """
        antes, ahora = self.avance_anterior_comparable, self.avance_actual_comparable
        if antes is None or ahora is None:
            return None
        return round(ahora - antes, 1)

    @property
    def merece_aviso(self) -> bool:
        """Si el cambio justifica avisar al cliente.

        Capa de datos para el issue #18: un retroceso es exactamente la alerta
        que nombra el doc 04 ("un certificado que vuelve a configuración
        clásica"), y un host nuevo amplía la superficie expuesta. Perder la
        medida de un host que antes se medía también se avisa, pero como lo
        que es: se dejó de ver, no empeoró. La decisión fina de qué se avisa y
        cómo se redacta es del agente, no de aquí.
        """
        perdidos = [c for c in self.sin_dato if c.nivel_anterior != "no_evaluable"]
        return bool(self.retrocesos or self.nuevos or self.desaparecidos or perdidos)

    def resumen(self) -> dict[str, Any]:
        return {
            "delta_avance": self.delta_avance,
            "base_comparable": list(self.base_comparable),
            "fuera_de_comparacion": list(self.fuera_de_comparacion),
            "retrocesos": [c.descripcion for c in self.retrocesos],
            "mejoras": [c.descripcion for c in self.mejoras],
            "nuevos": [c.descripcion for c in self.nuevos],
            "desaparecidos": [c.descripcion for c in self.desaparecidos],
            "sin_dato": [c.descripcion for c in self.sin_dato],
            "primeras_medidas": [c.descripcion for c in self.primeras_medidas],
            "merece_aviso": self.merece_aviso,
        }


def comparar(anterior: Indicador, actual: Indicador) -> Comparacion:
    previos = {h.objetivo: h for h in anterior.hosts}
    vigentes = {h.objetivo: h for h in actual.hosts}

    cambios: list[CambioHost] = []
    for objetivo in sorted(previos.keys() | vigentes.keys()):
        antes, ahora = previos.get(objetivo), vigentes.get(objetivo)
        if antes is None:
            clase = "nuevo"
        elif ahora is None:
            clase = "desaparecido"
        elif not ahora.evaluable:
            # Incluye el caso de que tampoco fuera evaluable antes.
            clase = "sin_dato"
        elif not antes.evaluable:
            clase = "primera_medida"
        elif ahora.orden > antes.orden:
            clase = "mejora"
        elif ahora.orden < antes.orden:
            clase = "retroceso"
        else:
            clase = "sin_cambio"
        cambios.append(
            CambioHost(
                objetivo=objetivo,
                clase=clase,
                nivel_anterior=antes.nivel if antes else None,
                nivel_actual=ahora.nivel if ahora else None,
            )
        )

    return Comparacion(anterior=anterior, actual=actual, cambios=tuple(cambios))
