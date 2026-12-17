"""El calendario de revisiones de un cliente, derivado de su alcance.

El doc 04 pide que los escáneres corran en un calendario por cliente, siempre
contra la lista de dominios autorizados y dentro de la ventana del contrato.
Este módulo arma ese calendario y no mucho más: **no escanea**. Devuelve qué
toca y cuándo, y la ejecución sigue pasando por `ControlDeAlcance.exigir()`,
que vuelve a comprobar la ventana el día en que se corre. Un calendario armado
en enero no autoriza nada en diciembre.

Seis reglas, cada una en el código:

1. El calendario sale del archivo de alcance, que sale del contrato firmado.
   No hay fechas guardadas aparte que puedan desalinearse del contrato.
2. Ninguna revisión se programa fuera de la ventana autorizada. Ni un día
   antes de `valido_desde` ni uno después de `valido_hasta`.
3. Una autorización vencida no produce una revisión tardía: produce ninguna.
   Lo que corresponde ahí es renovar el contrato, no correr el escáner.
4. Un comodín no es un objetivo. `*.ejemplo.com` cubre subdominios que nadie
   enumeró; desde internet no se pueden adivinar, así que el calendario los
   nombra como lo que son: una cobertura, no una lista.
5. Una frecuencia que el producto no sabe calcular falla al armar el
   calendario, antes de cualquier conexión, y no se convierte en "mensual" por
   defecto.
6. El calendario avisa que la autorización se acaba con un periodo de
   antelación. El silencio ahí es un servicio que se detiene sin que nadie se
   entere.
"""

from __future__ import annotations

from calendar import monthrange
from dataclasses import dataclass
from datetime import date
from typing import Any

from .alcance import Alcance, ErrorDeAlcance
from .auditoria import Auditoria

# Cada cuántos meses corresponde una revisión.
FRECUENCIAS = {
    "mensual": 1,
    "bimestral": 2,
    "trimestral": 3,
    "semestral": 6,
    "anual": 12,
}


def sumar_meses(fecha: date, meses: int) -> date:
    """Suma meses recortando el día al último del mes cuando no existe.

    El 31 de enero más un mes es el 28 o el 29 de febrero. Recortar es lo
    correcto: adelantarse al 1 de marzo movería la revisión a un mes que no le
    toca.
    """
    total = fecha.month - 1 + meses
    anio = fecha.year + total // 12
    mes = total % 12 + 1
    return date(anio, mes, min(fecha.day, monthrange(anio, mes)[1]))


@dataclass(frozen=True)
class RevisionProgramada:
    cliente: str
    autorizacion: str
    fecha: date
    numero: int

    @property
    def etiqueta(self) -> str:
        return f"revisión {self.numero} del {self.fecha.isoformat()}"


@dataclass(frozen=True)
class Calendario:
    alcance: Alcance
    revisiones: tuple[RevisionProgramada, ...]

    @classmethod
    def desde_alcance(cls, alcance: Alcance) -> Calendario:
        """Arma el calendario de una autorización. Falla si no sabe la frecuencia."""
        if alcance.frecuencia not in FRECUENCIAS:
            raise ErrorDeAlcance(
                f"frecuencia desconocida: {alcance.frecuencia!r}; el producto "
                f"sabe calcular {sorted(FRECUENCIAS)}. No se asume 'mensual': "
                "la cadencia la fija el contrato"
            )
        paso = FRECUENCIAS[alcance.frecuencia]
        revisiones: list[RevisionProgramada] = []
        fecha = alcance.valido_desde
        numero = 1
        while fecha <= alcance.valido_hasta:
            revisiones.append(
                RevisionProgramada(
                    cliente=alcance.cliente,
                    autorizacion=alcance.autorizacion,
                    fecha=fecha,
                    numero=numero,
                )
            )
            numero += 1
            fecha = sumar_meses(alcance.valido_desde, paso * (numero - 1))
        return cls(alcance=alcance, revisiones=tuple(revisiones))

    # --- Lo que se revisa ---------------------------------------------------

    @property
    def cada_cuantos_meses(self) -> int:
        return FRECUENCIAS[self.alcance.frecuencia]

    @property
    def objetivos(self) -> tuple[str, ...]:
        """Los hosts que el calendario puede nombrar: los dominios explícitos."""
        return self.alcance.dominios

    @property
    def comodines_sin_enumerar(self) -> tuple[str, ...]:
        """Las coberturas que nadie convirtió todavía en una lista de hosts."""
        return self.alcance.comodines

    # --- Qué toca y cuándo ---------------------------------------------------

    def proxima(self, hoy: date | None = None) -> RevisionProgramada | None:
        hoy = hoy or date.today()
        for r in self.revisiones:
            if r.fecha >= hoy:
                return r
        return None

    def dias_para_la_proxima(self, hoy: date | None = None) -> int | None:
        hoy = hoy or date.today()
        siguiente = self.proxima(hoy)
        return None if siguiente is None else (siguiente.fecha - hoy).days

    def toca_hoy(self, hoy: date | None = None) -> bool:
        hoy = hoy or date.today()
        return any(r.fecha == hoy for r in self.revisiones)

    def atrasadas(
        self, hoy: date | None = None, *, hechas: tuple[date, ...] = ()
    ) -> tuple[RevisionProgramada, ...]:
        """Las revisiones que ya pasaron y nadie corrió.

        `hechas` viene de afuera —de los estados guardados o de la bitácora—
        porque este módulo no sabe qué se ejecutó y no tiene por qué suponerlo.
        """
        hoy = hoy or date.today()
        return tuple(
            r for r in self.revisiones if r.fecha < hoy and r.fecha not in hechas
        )

    # --- La ventana del contrato ---------------------------------------------

    def vencida(self, hoy: date | None = None) -> bool:
        hoy = hoy or date.today()
        return hoy > self.alcance.valido_hasta

    def renovacion_pendiente(self, hoy: date | None = None) -> bool:
        """Cierto cuando la autorización se acaba dentro de un periodo."""
        hoy = hoy or date.today()
        if self.vencida(hoy):
            return True
        limite = sumar_meses(hoy, self.cada_cuantos_meses)
        return self.alcance.valido_hasta <= limite

    @property
    def advertencias(self) -> tuple[str, ...]:
        """Lo que una persona tiene que saber antes de confiar en el calendario."""
        avisos: list[str] = []
        if self.comodines_sin_enumerar:
            avisos.append(
                "El alcance autoriza comodines ("
                + ", ".join(f"*.{c}" for c in self.comodines_sin_enumerar)
                + "), que cubren subdominios que nadie enumeró. Desde internet "
                "no se pueden adivinar: alguien tiene que nombrarlos para que "
                "entren a la revisión."
            )
        if not self.objetivos:
            avisos.append(
                "El alcance no lista ningún dominio explícito, así que el "
                "calendario no tiene qué revisar hasta que alguien nombre los "
                "hosts que cubren los comodines."
            )
        if len(self.revisiones) == 1:
            avisos.append(
                "La ventana del contrato no alcanza para un segundo periodo de "
                f"la frecuencia acordada ({self.alcance.frecuencia}), así que "
                "no hay con qué comparar: la primera revisión es la línea de "
                "base y nada más."
            )
        return tuple(avisos)

    # --- Para quien lo ejecuta -------------------------------------------------

    def resumen(self, hoy: date | None = None) -> dict[str, Any]:
        hoy = hoy or date.today()
        siguiente = self.proxima(hoy)
        return {
            "cliente": self.alcance.cliente,
            "autorizacion": self.alcance.autorizacion,
            "frecuencia": self.alcance.frecuencia,
            "ventana": [
                self.alcance.valido_desde.isoformat(),
                self.alcance.valido_hasta.isoformat(),
            ],
            "revisiones": len(self.revisiones),
            "objetivos": list(self.objetivos),
            "comodines_sin_enumerar": list(self.comodines_sin_enumerar),
            "proxima": siguiente.fecha.isoformat() if siguiente else None,
            "dias_para_la_proxima": self.dias_para_la_proxima(hoy),
            "vencida": self.vencida(hoy),
            "renovacion_pendiente": self.renovacion_pendiente(hoy),
            "advertencias": list(self.advertencias),
        }

    def registrar_en(
        self, auditoria: Auditoria, *, hoy: date | None = None
    ) -> dict[str, Any]:
        return auditoria.registrar("calendario", **self.resumen(hoy))

    def markdown(self, hoy: date | None = None) -> str:
        hoy = hoy or date.today()
        p = [f"# Calendario de revisiones — {self.alcance.cliente}", ""]
        p.append(
            f"Autorización {self.alcance.autorizacion}, válida del "
            f"{self.alcance.valido_desde} al {self.alcance.valido_hasta}. "
            f"Frecuencia {self.alcance.frecuencia}: "
            f"{len(self.revisiones)} revisiones."
        )
        p.append("")

        if self.vencida(hoy):
            p.append(
                "> **Autorización vencida.** No se programa ninguna revisión "
                "más. Lo que corresponde es renovar el contrato, no correr el "
                "escáner: una autorización vencida no se arregla con una "
                "revisión tardía."
            )
            p.append("")
        elif self.renovacion_pendiente(hoy):
            p.append(
                "> **La autorización se acaba dentro de un periodo.** Si nadie "
                "la renueva, el servicio se detiene en "
                f"{self.alcance.valido_hasta} sin más aviso que este."
            )
            p.append("")

        p.append("## Qué se revisa")
        p.append("")
        if self.objetivos:
            p.extend(f"- `{o}`" for o in self.objetivos)
        else:
            p.append("- Ningún dominio explícito.")
        p.append("")

        p.append("## Cuándo")
        p.append("")
        siguiente = self.proxima(hoy)
        for r in self.revisiones:
            marca = " ← la próxima" if siguiente and r.numero == siguiente.numero else ""
            p.append(f"- {r.fecha.isoformat()} — revisión {r.numero}{marca}")
        p.append("")

        if self.advertencias:
            p.append("## Lo que este calendario no cubre")
            p.append("")
            p.extend(f"- {a}" for a in self.advertencias)
            p.append("")

        p.append(
            "El calendario dice cuándo toca; no autoriza nada por sí mismo. "
            "Cada objetivo vuelve a pasar por el control de alcance el día en "
            "que se revisa."
        )
        p.append("")
        return "\n".join(p)
