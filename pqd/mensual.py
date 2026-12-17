"""El borrador mensual del agente, y la persona que lo aprueba.

El doc 01 señala esta pieza como el mejor candidato agéntico y la que justifica
la mensualidad: corre sola cada mes, compara con el anterior y deja redactado
el mensaje. `alerta.py` ya decide qué merece aviso; lo que este módulo agrega
es quién puede mandarlo.

Seis reglas, cada una en el código y no en un párrafo:

1. Nadie manda sin aprobación, salvo donde una persona autorizó por anticipado
   que esa clase de alerta salga sola. La relajación es por clase y nunca en
   bloque: `Politica` no tiene forma de decir "todo automático".
2. Toda relajación lleva nombre, fecha y razón. Una excepción anónima no es una
   política, es un agujero.
3. Tres casos no se relajan nunca: una comparación que no es limpia (es
   justamente cuando la máquina no sabe si el cambio es real), un retroceso
   poscuántico (es la única alerta que afirma que al cliente le fue peor) y la
   primera revisión (no hay mes anterior con qué comparar, así que no hay nada
   que automatizar todavía).
4. Si el mensaje lleva un informe, el informe también tiene que estar aprobado.
   Si no, aprobar el mensaje mandaría de contrabando un documento sin revisar.
5. Un borrador no mezcla clientes: el de la decisión y el del informe tienen
   que ser el mismo que el del borrador.
6. El borrador dice con qué versión del producto se redactó y sabe apuntarse en
   la bitácora de auditoría, que es donde el doc 04 pide que quede todo.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .alerta import CLASES_DE_ALERTA, Decision
from .auditoria import Auditoria
from .indicador import AFIRMACION
from .informe import Informe, SinAprobacion

# Dos situaciones que no son alertas pero sí deciden si hace falta una persona.
SIN_CAMBIOS = "sin_cambios"
PRIMERA_REVISION = "primera_revision"

NO_SE_RELAJAN = frozenset(
    {"comparacion_no_limpia", "retroceso_poscuantico", PRIMERA_REVISION}
)

CLASES_RELAJABLES = tuple(
    c for c in CLASES_DE_ALERTA if c not in NO_SE_RELAJAN
) + (SIN_CAMBIOS,)

_ORDEN_EXTRA = {PRIMERA_REVISION: -2, SIN_CAMBIOS: -1}


def _orden_de_clase(clase: str) -> int:
    if clase in _ORDEN_EXTRA:
        return _ORDEN_EXTRA[clase]
    return CLASES_DE_ALERTA.index(clase)


def _ahora() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class Relajacion:
    """Permiso anticipado de una persona: esta clase de alerta sale sola."""

    clase: str
    autorizada_por: str
    razon: str
    momento: str = field(default_factory=_ahora)

    def __post_init__(self) -> None:
        if self.clase in NO_SE_RELAJAN:
            raise ValueError(
                f"la clase {self.clase!r} no se relaja: una persona la revisa "
                "siempre"
            )
        if self.clase not in CLASES_RELAJABLES:
            raise ValueError(f"clase desconocida: {self.clase!r}")
        if not self.autorizada_por.strip():
            raise ValueError(
                "una relajación sin el nombre de quien la autorizó no es una "
                "política, es un agujero"
            )
        if not self.razon.strip():
            raise ValueError(
                f"la relajación de {self.clase!r} no dice por qué; sin razón "
                "escrita nadie puede revisarla después"
            )


@dataclass(frozen=True)
class Politica:
    """Qué sale solo y qué espera a una persona.

    Vacía por defecto, que es lo que corresponde con los primeros clientes:
    todo pasa por una persona.
    """

    relajaciones: tuple[Relajacion, ...] = ()

    def __post_init__(self) -> None:
        clases = [r.clase for r in self.relajaciones]
        repetidas = sorted({c for c in clases if clases.count(c) > 1})
        if repetidas:
            raise ValueError(
                "hay dos relajaciones de la misma clase, así que no se sabría "
                f"cuál rige: {repetidas}"
            )

    @property
    def clases_relajadas(self) -> tuple[str, ...]:
        return tuple(sorted((r.clase for r in self.relajaciones), key=_orden_de_clase))

    def automatica(self, clase: str) -> bool:
        return clase in {r.clase for r in self.relajaciones}

    def por_clase(self, clase: str) -> Relajacion | None:
        for r in self.relajaciones:
            if r.clase == clase:
                return r
        return None

    def relajar(
        self, clase: str, *, autorizada_por: str, razon: str, momento: str | None = None
    ) -> Politica:
        """Devuelve una política nueva con una clase más en automático."""
        nueva = Relajacion(
            clase=clase,
            autorizada_por=autorizada_por,
            razon=razon,
            momento=momento or _ahora(),
        )
        return Politica(relajaciones=self.relajaciones + (nueva,))


@dataclass(frozen=True)
class BorradorMensual:
    cliente: str
    momento: str
    decision: Decision | None = None
    informe: Informe | None = None
    politica: Politica = field(default_factory=Politica)
    aprobado_por: str | None = None
    momento_de_aprobacion: str | None = None
    redactado_con: str = __version__

    def __post_init__(self) -> None:
        for pieza, nombre in ((self.decision, "la decisión"), (self.informe, "el informe")):
            if pieza is not None and pieza.cliente != self.cliente:
                raise ValueError(
                    f"{nombre} es de {pieza.cliente!r} y el borrador de "
                    f"{self.cliente!r}: un borrador no mezcla clientes"
                )

    @classmethod
    def desde_decision(
        cls,
        decision: Decision,
        *,
        informe: Informe | None = None,
        politica: Politica | None = None,
        momento: str | None = None,
    ) -> BorradorMensual:
        return cls(
            cliente=decision.cliente,
            momento=momento or decision.momento_actual,
            decision=decision,
            informe=informe,
            politica=politica or Politica(),
        )

    # --- Quién tiene que mirarlo -------------------------------------------

    @property
    def alertas(self) -> tuple[Any, ...]:
        return self.decision.alertas if self.decision else ()

    @property
    def clases_presentes(self) -> tuple[str, ...]:
        """Las situaciones que este mensaje contiene, en orden de lectura."""
        if self.decision is None:
            return (PRIMERA_REVISION,)
        if not self.alertas:
            return (SIN_CAMBIOS,)
        return tuple(sorted({a.clase for a in self.alertas}, key=_orden_de_clase))

    @property
    def clases_que_requieren_persona(self) -> tuple[str, ...]:
        return tuple(
            c for c in self.clases_presentes if not self.politica.automatica(c)
        )

    @property
    def sale_solo(self) -> bool:
        """Cierto solo si cada situación del mensaje está relajada por escrito."""
        return not self.clases_que_requieren_persona

    @property
    def aprobado(self) -> bool:
        return bool(self.aprobado_por)

    @property
    def informe_pendiente(self) -> bool:
        return self.informe is not None and not self.informe.aprobado

    @property
    def listo(self) -> bool:
        return (self.aprobado or self.sale_solo) and not self.informe_pendiente

    def aprobar(self, persona: str, *, momento: str | None = None) -> BorradorMensual:
        """Devuelve el borrador aprobado. No modifica el original."""
        if not persona.strip():
            raise ValueError("la aprobación necesita el nombre de quien aprueba")
        return replace(
            self,
            aprobado_por=persona.strip(),
            momento_de_aprobacion=momento or _ahora(),
        )

    def para_enviar(self) -> str:
        """El mensaje listo. Falla mientras le falte una aprobación.

        Nombra todo lo que falta, no lo primero que falta: el humo contra la
        red real mostró que un borrador sin aprobar y con informe sin aprobar
        se quejaba de una sola cosa, y quien lo arreglaba volvía a chocar con
        la otra.
        """
        faltan: list[str] = []
        if not (self.aprobado or self.sale_solo):
            faltan.append(
                "el mensaje no está aprobado y contiene situaciones que una "
                f"persona tiene que revisar ({list(self.clases_que_requieren_persona)})"
            )
        if self.informe_pendiente:
            faltan.append(
                "lleva un informe sin aprobar, y mandarlo sería mandar de "
                "contrabando un documento que nadie revisó"
            )
        if faltan:
            raise SinAprobacion(
                f"el mensaje de {self.cliente!r} no puede salir: "
                + "; ".join(faltan)
            )
        return self.markdown()

    def guardar(self, ruta: Path | str) -> Path:
        """Escribe el mensaje aprobado. Fuera del repositorio, siempre."""
        ruta = Path(ruta)
        ruta.parent.mkdir(parents=True, exist_ok=True)
        ruta.write_text(self.para_enviar(), encoding="utf-8")
        return ruta

    def registrar_en(self, auditoria: Auditoria) -> dict[str, Any]:
        """Deja el borrador en la bitácora, lo manden o no."""
        return auditoria.registrar(
            "borrador_mensual",
            cliente=self.cliente,
            momento=self.momento,
            redactado_con=self.redactado_con,
            alertas=len(self.alertas),
            descartes=len(self.decision.descartes) if self.decision else 0,
            clases=list(self.clases_presentes),
            requieren_persona=list(self.clases_que_requieren_persona),
            sale_solo=self.sale_solo,
            aprobado_por=self.aprobado_por,
            lleva_informe=self.informe is not None,
        )

    # --- El mensaje ---------------------------------------------------------

    def asunto(self) -> str:
        if self.decision is None:
            return f"Vigilancia poscuántica — {self.cliente}: primera revisión"
        inmediatas = len(self.decision.inmediatas)
        if inmediatas:
            varios = inmediatas > 1
            return (
                f"[Atención] Vigilancia poscuántica — {self.cliente}: "
                f"{inmediatas} {'avisos' if varios else 'aviso'} que "
                f"{'no esperan' if varios else 'no espera'} al mes"
            )
        mensuales = len(self.decision.mensuales)
        if mensuales:
            plural = "cambios" if mensuales > 1 else "cambio"
            return (
                f"Vigilancia poscuántica — {self.cliente}: "
                f"{mensuales} {plural} en esta revisión"
            )
        return f"Vigilancia poscuántica — {self.cliente}: sin cambios que avisar"

    def _encabezado(self) -> list[str]:
        p = [f"# Vigilancia poscuántica — {self.cliente}", ""]
        p.append(f"Revisión del {self.momento}.")
        p.append("")
        if self.aprobado:
            p.append(
                f"Revisado y aprobado por {self.aprobado_por} "
                f"el {self.momento_de_aprobacion}."
            )
        elif self.sale_solo:
            autorizadas = ", ".join(
                f"{c} (autorizó {self.politica.por_clase(c).autorizada_por})"
                for c in self.clases_presentes
            )
            p.append(
                "Este mensaje sale sin revisión porque una persona lo autorizó "
                f"por anticipado para estas situaciones: {autorizadas}."
            )
        else:
            p.append(
                "> **BORRADOR — SIN APROBAR.** Este mensaje no puede salir al "
                "cliente hasta que una persona lo revise y lo apruebe."
            )
        p.append("")
        return p

    def _cierre(self) -> list[str]:
        p = ["## Cómo se decidió qué avisar", ""]
        p.append(
            f"Lo redactó el agente de vigilancia con `pqd {self.redactado_con}`, "
            "a partir de la comparación entre esta revisión y la anterior."
        )
        p.append("")
        if self.decision is not None:
            p.append(
                f"- Cambios vistos: {len(self.decision.sobre_hosts) + len(self.decision.descartes)}"
            )
            p.append(f"- Avisados: {len(self.decision.sobre_hosts)}")
            p.append(
                f"- No avisados: {len(self.decision.descartes)}, por ruido, "
                "buenas noticias o por ser puntos que van al informe y no a "
                "una alerta. Cada uno queda en el registro con su motivo."
            )
            p.append("")
        relajadas = self.politica.clases_relajadas
        if relajadas:
            p.append("**Qué sale sin revisión humana, por autorización escrita:**")
            for c in relajadas:
                r = self.politica.por_clase(c)
                p.append(f"- `{c}` — autorizó {r.autorizada_por} el {r.momento}: {r.razon}")
            p.append("")
        if self.clases_que_requieren_persona and not self.aprobado:
            p.append(
                "**Esperan revisión de una persona:** "
                + ", ".join(f"`{c}`" for c in self.clases_que_requieren_persona)
                + "."
            )
            p.append("")
        return p

    def _del_informe(self) -> list[str]:
        if self.informe is None:
            return []
        p = ["## Lo que hay que hacer", ""]
        grupos = self.informe.grupos_de_accion
        if not grupos:
            p.append(
                "No quedan acciones pendientes en lo que se puede observar "
                "desde internet. Eso no dice que la empresa esté protegida: "
                "dice que estos controles, en esta fecha, se veían bien."
            )
            p.append("")
            return p
        for prioridad, delgrupo in self.informe.por_prioridad:
            p.append(f"**{prioridad} — {delgrupo[0].plazo}.**")
            for g in delgrupo:
                hosts = len(g.hosts)
                donde = f"{g.hosts[0]}" if hosts == 1 else f"{hosts} hosts"
                p.append(f"- {g.titulo} ({donde})")
            p.append("")
        pendientes = self.informe.sin_esfuerzo_declarado
        if pendientes:
            p.append(
                "Faltan esfuerzos declarados por el cliente en "
                f"{len(pendientes)} de estas acciones, así que su prioridad "
                "sale de la severidad sola. Declararlos puede subirlas de "
                "escalón."
            )
            p.append("")
        p.append(
            "El detalle de cada punto, con su evidencia, va en el informe de "
            "esta revisión."
        )
        p.append("")
        return p

    def markdown(self) -> str:
        p = self._encabezado()
        p.append(AFIRMACION)
        p.append("")
        if self.decision is None:
            p.append("## Primera revisión")
            p.append("")
            p.append(
                "No hay un mes anterior con qué comparar, así que esta revisión "
                "es la línea de base. El mes que viene se compara contra esta y "
                "el mensaje empieza a hablar de cambios."
            )
            p.append("")
        else:
            p.append(self.decision.markdown())
        p.extend(self._del_informe())
        p.extend(self._cierre())
        return "\n".join(p)
