"""Almacén de evidencia y hallazgos.

Regla no negociable: un hallazgo sin la salida de la herramienta que lo
respalda no entra al informe. Aquí eso es un error en tiempo de construcción,
no una advertencia.

La evidencia es la salida cruda de la herramienta, sin interpretar. Lo que el
agente concluye a partir de ella vive en el hallazgo, aparte y siempre
referenciando su evidencia.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .auditoria import Auditoria

SEVERIDADES = ("informativo", "bajo", "medio", "alto", "critico")


@dataclass(frozen=True)
class Evidencia:
    identificador: str
    herramienta: str
    version_herramienta: str
    argumentos: tuple[str, ...]
    objetivo: str
    momento: str
    codigo_salida: int
    salida: str
    error: str
    huella: str

    def como_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["argumentos"] = list(self.argumentos)
        return d


@dataclass(frozen=True)
class Hallazgo:
    """Un hallazgo del informe. `evidencia` es obligatorio."""

    clave: str
    objetivo: str
    titulo: str
    severidad: str
    evidencia: str
    detalle: str = ""
    recomendacion: str = ""
    datos: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.evidencia:
            raise ValueError(
                f"el hallazgo {self.clave!r} sobre {self.objetivo!r} no tiene "
                "evidencia; sin evidencia no entra al informe"
            )
        if self.severidad not in SEVERIDADES:
            raise ValueError(
                f"severidad desconocida {self.severidad!r}; "
                f"use una de {', '.join(SEVERIDADES)}"
            )

    @property
    def orden(self) -> int:
        """Mayor es más urgente. Para ordenar el informe por riesgo."""
        return SEVERIDADES.index(self.severidad)


class AlmacenDeEvidencia:
    def __init__(self, raiz: Path | str, auditoria: Auditoria) -> None:
        self.raiz = Path(raiz)
        self.auditoria = auditoria
        self.raiz.mkdir(parents=True, exist_ok=True)

    def guardar(
        self,
        *,
        herramienta: str,
        version_herramienta: str,
        argumentos: tuple[str, ...] | list[str],
        objetivo: str,
        codigo_salida: int,
        salida: str,
        error: str = "",
    ) -> Evidencia:
        momento = datetime.now(timezone.utc).isoformat(timespec="seconds")
        argumentos = tuple(argumentos)
        huella = hashlib.sha256(
            "\x00".join([herramienta, objetivo, momento, salida, error]).encode("utf-8")
        ).hexdigest()
        identificador = f"{objetivo}-{herramienta}-{huella[:12]}"

        ev = Evidencia(
            identificador=identificador,
            herramienta=herramienta,
            version_herramienta=version_herramienta,
            argumentos=argumentos,
            objetivo=objetivo,
            momento=momento,
            codigo_salida=codigo_salida,
            salida=salida,
            error=error,
            huella=huella,
        )

        ruta = self.raiz / f"{identificador}.json"
        ruta.write_text(
            json.dumps(ev.como_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        # El registro de auditoría guarda la referencia, nunca la evidencia.
        self.auditoria.registrar(
            "evidencia_guardada",
            evidencia=identificador,
            herramienta=herramienta,
            version_herramienta=version_herramienta,
            objetivo=objetivo,
            codigo_salida=codigo_salida,
            huella=huella,
        )
        return ev

    def leer(self, identificador: str) -> Evidencia:
        ruta = self.raiz / f"{identificador}.json"
        datos = json.loads(ruta.read_text(encoding="utf-8"))
        datos["argumentos"] = tuple(datos["argumentos"])
        return Evidencia(**datos)

    def verificar(self, identificador: str) -> bool:
        """Comprueba que la evidencia guardada no haya sido alterada."""
        ev = self.leer(identificador)
        recalculada = hashlib.sha256(
            "\x00".join(
                [ev.herramienta, ev.objetivo, ev.momento, ev.salida, ev.error]
            ).encode("utf-8")
        ).hexdigest()
        return recalculada == ev.huella
