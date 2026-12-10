"""Registro de auditoría: append-only, legible por una persona.

Sirve para demostrar que se actuó dentro de la autorización, requisito que el
doc 06 vincula a la Ley 1273 de 2009. Guarda referencias a la evidencia, nunca
la evidencia misma.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class Auditoria:
    def __init__(self, ruta: Path | str) -> None:
        self.ruta = Path(ruta)
        self.ruta.parent.mkdir(parents=True, exist_ok=True)

    def registrar(self, accion: str, **datos: Any) -> dict[str, Any]:
        entrada = {
            "momento": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "accion": accion,
            **datos,
        }
        linea = json.dumps(entrada, ensure_ascii=False, sort_keys=True)
        # Append en una sola escritura: el registro no debe quedar entrelazado
        # si dos ejecuciones coinciden.
        fd = os.open(self.ruta, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (linea + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        return entrada

    def leer(self) -> list[dict[str, Any]]:
        if not self.ruta.exists():
            return []
        with self.ruta.open(encoding="utf-8") as f:
            return [json.loads(l) for l in f if l.strip()]
