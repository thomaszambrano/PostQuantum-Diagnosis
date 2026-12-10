"""El alcance se aplica en el código, no en el prompt.

Todo escáner llama a `ControlDeAlcance.exigir()` como primera sentencia. No
debe existir ningún camino de código que llegue a la red sin pasar por aquí,
de modo que el agente no pueda salirse del alcance aunque se equivoque.

El archivo de alcance se deriva del contrato firmado, nunca al revés.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from datetime import date
from ipaddress import ip_address
from pathlib import Path

from .auditoria import Auditoria

# Una etiqueta DNS: 1-63 caracteres, sin guion al principio ni al final.
_ETIQUETA = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")

_CAMPOS = ("cliente", "autorizacion", "responsable", "valido_desde", "valido_hasta")


class ErrorDeAlcance(Exception):
    """El archivo de alcance es inválido."""


class ViolacionDeAlcance(Exception):
    """Se intentó actuar fuera de la autorización."""


def normalizar(objetivo: str) -> str:
    """Devuelve el nombre de host canónico o falla.

    Rechaza cualquier cosa que no sea un nombre de host: URLs, puertos,
    credenciales e IPs. Admitir una IP exigiría autorización aparte, porque una
    IP puede alojar sistemas de terceros.
    """
    if not isinstance(objetivo, str) or not objetivo.strip():
        raise ErrorDeAlcance("objetivo vacío")

    bruto = objetivo.strip()
    for prohibido in ("://", "/", "?", "#", "@", ":", " ", "\t", "*"):
        if prohibido in bruto:
            raise ErrorDeAlcance(f"el objetivo no es un nombre de host: {objetivo!r}")

    nombre = bruto.rstrip(".").lower()
    try:
        ip_address(nombre)
    except ValueError:
        pass
    else:
        raise ErrorDeAlcance(
            f"las direcciones IP requieren autorización aparte: {nombre}"
        )

    try:
        nombre = nombre.encode("idna").decode("ascii")
    except UnicodeError as e:
        raise ErrorDeAlcance(f"nombre de host inválido: {objetivo!r}") from e

    if len(nombre) > 253 or "." not in nombre:
        raise ErrorDeAlcance(f"nombre de host inválido: {objetivo!r}")
    if not all(_ETIQUETA.match(e) for e in nombre.split(".")):
        raise ErrorDeAlcance(f"nombre de host inválido: {objetivo!r}")
    return nombre


@dataclass(frozen=True)
class Alcance:
    cliente: str
    autorizacion: str
    responsable: str
    valido_desde: date
    valido_hasta: date
    dominios: tuple[str, ...] = ()
    comodines: tuple[str, ...] = ()
    frecuencia: str = "mensual"

    @classmethod
    def desde_archivo(cls, ruta: Path | str) -> Alcance:
        ruta = Path(ruta)
        with ruta.open("rb") as f:
            datos = tomllib.load(f)

        faltantes = [c for c in _CAMPOS if c not in datos]
        if faltantes:
            raise ErrorDeAlcance(
                f"{ruta}: faltan campos del contrato: {', '.join(faltantes)}"
            )
        for campo in ("valido_desde", "valido_hasta"):
            if not isinstance(datos[campo], date):
                raise ErrorDeAlcance(
                    f"{ruta}: {campo} debe ser una fecha (AAAA-MM-DD)"
                )
        if datos["valido_hasta"] < datos["valido_desde"]:
            raise ErrorDeAlcance(
                f"{ruta}: la ventana de autorización termina antes de empezar"
            )

        dominios, comodines = [], []
        for entrada in datos.get("dominios", []):
            if not isinstance(entrada, str):
                raise ErrorDeAlcance(
                    f"{ruta}: entrada de dominio inválida: {entrada!r}"
                )
            if entrada.startswith("*."):
                comodines.append(normalizar(entrada[2:]))
            else:
                dominios.append(normalizar(entrada))
        if not dominios and not comodines:
            raise ErrorDeAlcance(f"{ruta}: el alcance no autoriza ningún dominio")

        return cls(
            cliente=str(datos["cliente"]),
            autorizacion=str(datos["autorizacion"]),
            responsable=str(datos["responsable"]),
            valido_desde=datos["valido_desde"],
            valido_hasta=datos["valido_hasta"],
            dominios=tuple(sorted(set(dominios))),
            comodines=tuple(sorted(set(comodines))),
            frecuencia=str(datos.get("frecuencia", "mensual")),
        )

    def vigente(self, hoy: date | None = None) -> bool:
        hoy = hoy or date.today()
        return self.valido_desde <= hoy <= self.valido_hasta

    def cubre(self, nombre: str) -> bool:
        """`nombre` debe venir ya normalizado."""
        if nombre in self.dominios:
            return True
        # El punto es lo que impide que "ejemplo.com.atacante.com" case con
        # "*.ejemplo.com": ese nombre termina en "atacante.com".
        return any(nombre.endswith("." + base) for base in self.comodines)


class ControlDeAlcance:
    def __init__(self, alcance: Alcance, auditoria: Auditoria) -> None:
        self.alcance = alcance
        self.auditoria = auditoria

    def exigir(self, objetivo: str, *, hoy: date | None = None) -> str:
        """Devuelve el nombre normalizado si está autorizado; si no, falla.

        Toda comprobación queda registrada, permitida o denegada.
        """
        hoy = hoy or date.today()
        try:
            nombre = normalizar(objetivo)
        except ErrorDeAlcance as e:
            self._registrar(objetivo, False, str(e), hoy)
            raise

        if not self.alcance.vigente(hoy):
            motivo = (
                f"fuera de la ventana autorizada "
                f"({self.alcance.valido_desde} a {self.alcance.valido_hasta})"
            )
            self._registrar(nombre, False, motivo, hoy)
            raise ViolacionDeAlcance(f"{nombre}: {motivo}")

        if not self.alcance.cubre(nombre):
            motivo = "no figura en los dominios autorizados"
            self._registrar(nombre, False, motivo, hoy)
            raise ViolacionDeAlcance(f"{nombre}: {motivo}")

        self._registrar(nombre, True, None, hoy)
        return nombre

    def permitido(self, objetivo: str, *, hoy: date | None = None) -> bool:
        try:
            self.exigir(objetivo, hoy=hoy)
        except (ErrorDeAlcance, ViolacionDeAlcance):
            return False
        return True

    def _registrar(
        self, objetivo: str, permitido: bool, motivo: str | None, hoy: date
    ) -> None:
        self.auditoria.registrar(
            "comprobacion_de_alcance",
            objetivo=objetivo,
            permitido=permitido,
            motivo=motivo,
            cliente=self.alcance.cliente,
            autorizacion=self.alcance.autorizacion,
            fecha_evaluada=hoy.isoformat(),
        )
