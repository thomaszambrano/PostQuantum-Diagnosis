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


@dataclass(frozen=True)
class CambioHost:
    objetivo: str
    clase: str
    nivel_anterior: str | None
    nivel_actual: str | None

    @property
    def descripcion(self) -> str:
        if self.clase == "nuevo":
            return f"{self.objetivo}: host nuevo en {ETIQUETAS[self.nivel_actual]}"
        if self.clase == "desaparecido":
            return f"{self.objetivo}: ya no responde (antes {ETIQUETAS[self.nivel_anterior]})"
        if self.clase == "sin_cambio":
            return f"{self.objetivo}: sin cambios ({ETIQUETAS[self.nivel_actual]})"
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
    def delta_avance(self) -> float | None:
        if self.anterior.avance is None or self.actual.avance is None:
            return None
        return round(self.actual.avance - self.anterior.avance, 1)

    @property
    def merece_aviso(self) -> bool:
        """Si el cambio justifica avisar al cliente.

        Capa de datos para el issue #18: un retroceso es exactamente la alerta
        que nombra el doc 04 ("un certificado que vuelve a configuración
        clásica"), y un host nuevo amplía la superficie expuesta. La decisión
        fina de qué se avisa y cómo se redacta es del agente, no de aquí.
        """
        return bool(self.retrocesos or self.nuevos or self.desaparecidos)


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
