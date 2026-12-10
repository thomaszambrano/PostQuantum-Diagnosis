"""Las pruebas no tocan la red ni lanzan procesos.

Importa más de lo que parece: un descuido que deje una prueba escaneando un
host real convierte el CI en un escáner que corre sin autorización escrita, y
el doc 06 vincula eso a la Ley 1273 de 2009. El guardarraíl lo vuelve
imposible por construcción en vez de por disciplina.

Todo acceso a la red de este código pasa por un subproceso de openssl, así que
se bloquean las dos vías: sockets de Python y creación de procesos.

Una prueba que necesite el entorno de verdad se marca con `@pytest.mark.entorno`
y queda exenta. El CI las excluye, porque ahí medirían el runner y no la
máquina del operador.
"""

import socket
import subprocess

import pytest


class RedBloqueada(RuntimeError):
    """Una prueba intentó salir a la red."""


class ProcesoBloqueado(RuntimeError):
    """Una prueba intentó lanzar un proceso externo."""


@pytest.fixture(autouse=True)
def _sin_red_ni_procesos(request, monkeypatch):
    if request.node.get_closest_marker("entorno"):
        return

    def bloquear_socket(self, direccion, *a, **k):
        raise RedBloqueada(
            f"la prueba intentó conectarse a {direccion!r}. Las pruebas no "
            "escanean hosts reales; marque la prueba con @pytest.mark.entorno "
            "si de verdad necesita el entorno."
        )

    def bloquear_create_connection(direccion, *a, **k):
        raise RedBloqueada(f"la prueba intentó conectarse a {direccion!r}.")

    def bloquear_popen(self, argumentos, *a, **k):
        raise ProcesoBloqueado(
            f"la prueba intentó lanzar {argumentos!r}. Todo acceso a la red de "
            "este código pasa por un subproceso; marque la prueba con "
            "@pytest.mark.entorno si de verdad necesita lanzarlo."
        )

    monkeypatch.setattr(socket.socket, "connect", bloquear_socket)
    monkeypatch.setattr(socket, "create_connection", bloquear_create_connection)
    monkeypatch.setattr(subprocess.Popen, "__init__", bloquear_popen)
