"""Un solo saludo TLS por host, compartido por los escáneres que lo leen.

Existe por el issue #20. Dos saludos al mismo nombre pueden caer en nodos
distintos de un balanceador y entregar datos que no concuerdan: el escáner de
TLS vería un grupo híbrido y el de certificados una cadena de otro servidor,
y el informe diría dos cosas de un host que nunca estuvo en ese estado. Con
una sola captura eso no puede pasar: los dos escáneres leen la misma salida.

La otra mitad del issue es que un saludo puede no llegar a producir nada.
Revisando hosts reales, el mismo objetivo entregó su cadena completa en una
corrida y cortó el saludo sin entregar nada minutos después, sin patrón.
De ahí la política de esta captura:

- **Se reintenta solo una captura inservible**, la que no trajo nada que
  analizar o que muestra un saludo cortado. Qué cuenta como inservible lo
  decide `texto.servible`, y no es obvio: openssl imprime la línea de
  protocolo incluso en un saludo que nunca llegó a nada. Un host puede estar
  cortando conexiones de forma intermitente, y una corrida perdida no es un
  dato sobre su configuración.
- **Una captura servible no se reintenta nunca.** Pedir un segundo saludo
  "para confirmar" traería justo el problema que este módulo evita: dos
  respuestas distintas del mismo nombre y ninguna razón para preferir una.
- **Cada intento deja su evidencia**, incluidos los que no sirvieron. La
  regla del doc 05 es que todo hallazgo lleve la salida que lo respalda; un
  intento borrado haría imposible revisar por qué se concluyó algo.

Sobre esa evidencia hay un detalle que conviene conocer antes de auditar una
revisión: el identificador de una evidencia se deriva de su contenido, así
que dos intentos con la misma salida dentro del mismo segundo apuntan al
mismo archivo. No se pierde nada, porque ese archivo es idéntico byte a byte
en los dos casos, pero el número de intentos no se cuenta mirando archivos:
se cuenta en el registro de auditoría, que tiene una entrada por guardado.
"""

from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass, field
from datetime import date

from ..alcance import ControlDeAlcance
from ..evidencia import AlmacenDeEvidencia
from .texto import servible as _servible
from .tls import ESPERA, exigir_herramienta

# Intentos en total, no reintentos: 1 captura y 2 oportunidades más si la
# primera no trajo nada.
INTENTOS = 3
# Pausa entre intentos. Un corte intermitente no se arregla insistiendo en el
# mismo milisegundo, y el host no es nuestro: no se le hacen ráfagas.
PAUSA = 1.0

@dataclass(frozen=True)
class Saludo:
    """Una captura de saludo TLS, con la cuenta de lo que costó obtenerla."""

    objetivo: str
    salida: str
    evidencia: str
    evidencias: tuple[str, ...] = field(default_factory=tuple)
    codigo_salida: int = 0

    @property
    def intentos(self) -> int:
        return len(self.evidencias)

    @property
    def servible(self) -> bool:
        """Si la captura trae algo que se pueda analizar. Ver `texto`."""
        return _servible(self.salida)

    @property
    def intermitente(self) -> bool:
        """Si hubo que repetir para obtener algo.

        Un host que solo contesta al segundo o tercer intento está cortando
        conexiones, y eso conviene decirlo aunque la captura final sirva.
        """
        return self.servible and self.intentos > 1


def _una_captura(
    ruta_openssl: str,
    version_texto: str,
    nombre: str,
    puerto: int,
    almacen: AlmacenDeEvidencia,
) -> tuple[str, str, int]:
    """Hace un saludo y guarda su evidencia.

    Devuelve la salida, el identificador de la evidencia y el código de
    salida de openssl.
    """
    argumentos = [
        ruta_openssl,
        "s_client",
        "-connect",
        f"{nombre}:{puerto}",
        "-servername",
        nombre,
        "-showcerts",
    ]
    try:
        proc = subprocess.run(
            argumentos, input="", capture_output=True, text=True, timeout=ESPERA
        )
        salida, error, codigo = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired:
        salida, error, codigo = "", f"sin respuesta en {ESPERA}s", 124

    ev = almacen.guardar(
        herramienta="openssl s_client",
        version_herramienta=version_texto,
        argumentos=tuple(argumentos[1:]),
        objetivo=nombre,
        codigo_salida=codigo,
        salida=salida,
        error=error,
    )
    return salida, ev.identificador, codigo


def capturar(
    objetivo: str,
    control: ControlDeAlcance,
    almacen: AlmacenDeEvidencia,
    *,
    puerto: int = 443,
    binario: str = "openssl",
    intentos: int = INTENTOS,
    pausa: float = PAUSA,
    hoy: date | None = None,
    dormir=time.sleep,
) -> Saludo:
    """Captura un saludo de un objetivo autorizado.

    El alcance se valida antes de conectar, y antes de buscar la herramienta.
    """
    nombre = control.exigir(objetivo, hoy=hoy)
    ruta_openssl, version_texto = exigir_herramienta(binario)

    evidencias: list[str] = []
    salida, evidencia, codigo = "", "", 0
    for intento in range(1, max(1, intentos) + 1):
        if intento > 1 and pausa:
            dormir(pausa)
        salida, evidencia, codigo = _una_captura(
            ruta_openssl, version_texto, nombre, puerto, almacen
        )
        evidencias.append(evidencia)
        candidato = Saludo(objetivo=nombre, salida=salida, evidencia=evidencia)
        if candidato.servible:
            break

    return Saludo(
        objetivo=nombre,
        salida=salida,
        evidencia=evidencia,
        evidencias=tuple(evidencias),
        codigo_salida=codigo,
    )
