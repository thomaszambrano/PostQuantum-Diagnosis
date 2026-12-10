"""Lectura del texto que imprime `openssl s_client`.

Un solo lugar para decidir si una captura de saludo trae algo que analizar.
Viven aquí, y no en cada escáner, porque la decisión es la misma para todos y
porque equivocarla hace que el producto afirme cosas que nunca observó.

La trampa concreta, encontrada revisando hosts reales: **openssl imprime
`Protocol: TLSv1.3` incluso cuando el saludo se cortó y nunca hubo
conversación.** Un host que acepta el TCP, negocia la versión y cierra sin
entregar certificado produce una salida que trae la línea de protocolo, la
línea de grupo con `<NULL>`, y `Verify return code: 0 (ok)`. Leída sin
cuidado, esa captura hace que el escáner de TLS informe un host alcanzable
con intercambio indeterminado y el de certificados una cadena verificada:
tres afirmaciones sobre una conversación que no ocurrió.

Las marcas que delatan el corte son otras: openssl dice cuántos bytes leyó
del servidor, si hubo certificado y qué cifrado quedó negociado. Un saludo
que no llegó a nada deja al menos una de las tres.
"""

from __future__ import annotations

import re

_PROTOCOLO = re.compile(r"^\s*Protocol\s*:\s*(\S+)", re.I | re.M)
_PEM = re.compile(r"-----BEGIN CERTIFICATE-----", re.I)

# Cada una es, por sí sola, prueba de que el saludo no llegó a completarse.
_CORTES = (
    re.compile(r"no peer certificate available", re.I),
    re.compile(r"SSL handshake has read 0 bytes", re.I),
    re.compile(r"Cipher is \(NONE\)", re.I),
)


def trae_protocolo(salida: str) -> bool:
    return bool(_PROTOCOLO.search(salida))


def trae_certificado(salida: str) -> bool:
    return bool(_PEM.search(salida))


def cortado(salida: str) -> bool:
    """Si la captura muestra un saludo que no llegó a completarse."""
    return any(c.search(salida) for c in _CORTES)


def servible(salida: str) -> bool:
    """Si la captura trae algo que se pueda analizar.

    No es lo mismo que "el host está bien": un host que contesta sin TLS 1.3
    produce una captura servible y su propio hallazgo.
    """
    if cortado(salida):
        return False
    return trae_protocolo(salida) or trae_certificado(salida)
