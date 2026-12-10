"""Pruebas de la captura compartida del saludo TLS. No tocan la red.

La política que se verifica aquí sale del issue #20: una captura servible no
se repite, una inservible sí, y todo intento deja evidencia.
"""

from datetime import date

import pytest

from pqd.alcance import Alcance, ControlDeAlcance, ViolacionDeAlcance
from pqd.auditoria import Auditoria
from pqd.escaneres import saludo as mod
from pqd.evidencia import AlmacenDeEvidencia

HOY = date(2026, 6, 1)

# Una captura que sirve: trae protocolo.
SERVIBLE = """CONNECTED(00000005)
---
Protocol: TLSv1.3
Negotiated TLS1.3 group: X25519MLKEM768
---
"""

# Salida real de un saludo cortado. La trampa está a la vista: trae
# `Protocol: TLSv1.3` aunque no hubo conversación, y leer esa línea como
# "sirve" dejaba la política de reintentos sin efecto.
CORTADA = """CONNECTED(00000005)
---
no peer certificate available
---
No client certificate CA names sent
Negotiated TLS1.3 group: <NULL>
---
SSL handshake has read 0 bytes and written 1553 bytes
Verification: OK
---
New, (NONE), Cipher is (NONE)
Protocol: TLSv1.3
This TLS version forbids renegotiation.
Verify return code: 0 (ok)
---
"""

# Un host que entrega certificado sin que se pueda leer el protocolo igual
# deja algo que analizar.
SOLO_CERTIFICADO = """CONNECTED(00000005)
---
Certificate chain
 0 s:CN=ejemplo.com
-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----
---
"""


@pytest.fixture
def entorno(tmp_path):
    alcance = Alcance(
        cliente="Cliente",
        autorizacion="contrato-1",
        responsable="r@cliente.co",
        valido_desde=date(2026, 1, 1),
        valido_hasta=date(2026, 12, 31),
        dominios=("autorizado.com",),
    )
    aud = Auditoria(tmp_path / "aud.jsonl")
    return (
        ControlDeAlcance(alcance, aud),
        AlmacenDeEvidencia(tmp_path / "ev", aud),
    )


def _capturas(monkeypatch, salidas):
    """Reemplaza el saludo por una lista de salidas, una por intento."""
    hechas = []
    monkeypatch.setattr(mod, "exigir_herramienta", lambda b: ("/usr/bin/openssl", "OpenSSL 3.5.5"))

    def falsa(ruta, version, nombre, puerto, almacen):
        salida = salidas[min(len(hechas), len(salidas) - 1)]
        hechas.append(nombre)
        ev = almacen.guardar(
            herramienta="openssl s_client",
            version_herramienta=version,
            argumentos=("s_client", "-connect", f"{nombre}:{puerto}"),
            objetivo=nombre,
            codigo_salida=0,
            salida=salida,
            error="",
        )
        return salida, ev.identificador, 0

    monkeypatch.setattr(mod, "_una_captura", falsa)
    return hechas


def test_el_alcance_se_valida_antes_de_buscar_la_herramienta(entorno, monkeypatch):
    ctl, alm = entorno

    def no_debe_llamarse(*a, **k):
        raise AssertionError("se buscó openssl antes de validar el alcance")

    monkeypatch.setattr(mod, "exigir_herramienta", no_debe_llamarse)
    with pytest.raises(ViolacionDeAlcance):
        mod.capturar("ajeno.com", ctl, alm, hoy=HOY)


def test_una_captura_servible_no_se_repite(entorno, monkeypatch):
    """Pedir un segundo saludo "para confirmar" traería dos respuestas
    distintas del mismo nombre y ninguna razón para preferir una."""
    ctl, alm = entorno
    hechas = _capturas(monkeypatch, [SERVIBLE])

    s = mod.capturar("autorizado.com", ctl, alm, hoy=HOY, pausa=0)

    assert len(hechas) == 1
    assert s.intentos == 1
    assert s.servible
    assert not s.intermitente


def test_una_captura_cortada_se_repite_hasta_el_limite(entorno, monkeypatch):
    ctl, alm = entorno
    hechas = _capturas(monkeypatch, [CORTADA])

    s = mod.capturar("autorizado.com", ctl, alm, hoy=HOY, intentos=3, pausa=0)

    assert len(hechas) == 3
    assert s.intentos == 3
    assert not s.servible
    assert not s.intermitente  # no hay nada que sirva: no es "respondió tarde"


def test_el_reintento_se_detiene_en_cuanto_algo_sirve(entorno, monkeypatch):
    ctl, alm = entorno
    hechas = _capturas(monkeypatch, [CORTADA, SERVIBLE, SERVIBLE])

    s = mod.capturar("autorizado.com", ctl, alm, hoy=HOY, intentos=3, pausa=0)

    assert len(hechas) == 2
    assert s.salida == SERVIBLE
    assert s.intermitente


def test_cada_intento_deja_su_evidencia(entorno, monkeypatch):
    """La regla del doc 05 es que todo hallazgo lleve la salida que lo
    respalda. Un intento borrado haría imposible revisar por qué se concluyó
    algo."""
    ctl, alm = entorno
    _capturas(monkeypatch, [CORTADA, CORTADA, SERVIBLE])

    s = mod.capturar("autorizado.com", ctl, alm, hoy=HOY, intentos=3, pausa=0)

    assert len(s.evidencias) == 3
    # La que se analiza es la última, la que respondió.
    assert s.evidencia == s.evidencias[-1]
    for identificador in s.evidencias:
        assert alm.leer(identificador).objetivo == "autorizado.com"
    assert alm.leer(s.evidencia).salida == SERVIBLE
    assert alm.leer(s.evidencias[0]).salida == CORTADA


def test_dos_intentos_identicos_en_el_mismo_segundo_comparten_evidencia(entorno, monkeypatch):
    """El identificador de una evidencia es su contenido: dos intentos con la
    misma salida en el mismo segundo apuntan al mismo archivo, que es idéntico
    byte a byte. Lo que cuenta los intentos es el registro de auditoría, con
    una entrada por guardado."""
    ctl, alm = entorno
    _capturas(monkeypatch, [CORTADA, CORTADA, SERVIBLE])

    s = mod.capturar("autorizado.com", ctl, alm, hoy=HOY, intentos=3, pausa=0)

    assert s.intentos == 3
    assert s.evidencias[0] == s.evidencias[1]
    guardados = [
        e for e in alm.auditoria.leer() if e["accion"] == "evidencia_guardada"
    ]
    assert len(guardados) == 3


def test_un_certificado_sin_protocolo_legible_ya_es_servible(entorno, monkeypatch):
    """Hay algo que analizar, así que insistir sería pedirle al host otra
    respuesta que podría no concordar con esta."""
    ctl, alm = entorno
    hechas = _capturas(monkeypatch, [SOLO_CERTIFICADO])

    s = mod.capturar("autorizado.com", ctl, alm, hoy=HOY, intentos=3, pausa=0)

    assert len(hechas) == 1
    assert s.servible


def test_la_pausa_va_entre_intentos_y_no_antes_del_primero(entorno, monkeypatch):
    """El host no es nuestro: no se le hacen ráfagas."""
    ctl, alm = entorno
    _capturas(monkeypatch, [CORTADA])
    esperas = []

    mod.capturar(
        "autorizado.com",
        ctl,
        alm,
        hoy=HOY,
        intentos=3,
        pausa=1.5,
        dormir=esperas.append,
    )

    assert esperas == [1.5, 1.5]


def test_un_solo_intento_sigue_haciendo_una_captura(entorno, monkeypatch):
    ctl, alm = entorno
    hechas = _capturas(monkeypatch, [CORTADA])

    s = mod.capturar("autorizado.com", ctl, alm, hoy=HOY, intentos=0, pausa=0)

    assert len(hechas) == 1
    assert s.intentos == 1


def test_el_nombre_consultado_es_el_que_valido_el_alcance(entorno, monkeypatch):
    """No se consulta lo que llegó por parámetro, sino lo que el control
    devolvió."""
    ctl, alm = entorno
    hechas = _capturas(monkeypatch, [SERVIBLE])

    s = mod.capturar("  AUTORIZADO.COM.  ", ctl, alm, hoy=HOY, pausa=0)

    assert hechas == ["autorizado.com"]
    assert s.objetivo == "autorizado.com"


def test_un_tiempo_agotado_queda_registrado_como_intento(entorno, monkeypatch):
    """`_una_captura` de verdad, con el subprocess reemplazado: un tiempo
    agotado deja evidencia con el código 124 y se cuenta como intento."""
    import subprocess

    ctl, alm = entorno
    monkeypatch.setattr(
        mod, "exigir_herramienta", lambda b: ("/usr/bin/openssl", "OpenSSL 3.5.5")
    )

    def se_agota(*a, **k):
        raise subprocess.TimeoutExpired(cmd="openssl", timeout=mod.ESPERA)

    monkeypatch.setattr(mod.subprocess, "run", se_agota)

    s = mod.capturar("autorizado.com", ctl, alm, hoy=HOY, intentos=2, pausa=0)

    assert s.intentos == 2
    assert not s.servible
    assert s.codigo_salida == 124
    ev = alm.leer(s.evidencia)
    assert ev.codigo_salida == 124
    assert ev.salida == ""
    assert "sin respuesta" in ev.error


def test_una_captura_real_guarda_la_salida_de_openssl(entorno, monkeypatch):
    """La otra mitad de `_una_captura`: lo que imprime la herramienta queda
    en la evidencia tal cual, sin recortes."""
    import subprocess

    ctl, alm = entorno
    monkeypatch.setattr(
        mod, "exigir_herramienta", lambda b: ("/usr/bin/openssl", "OpenSSL 3.5.5")
    )
    vistos = []

    def falso(argumentos, **k):
        vistos.append(argumentos)
        return subprocess.CompletedProcess(argumentos, 0, SERVIBLE, "aviso")

    monkeypatch.setattr(mod.subprocess, "run", falso)

    s = mod.capturar("autorizado.com", ctl, alm, hoy=HOY, pausa=0)

    assert vistos[0][:3] == ["/usr/bin/openssl", "s_client", "-connect"]
    assert "autorizado.com:443" in vistos[0]
    assert "-showcerts" in vistos[0]
    ev = alm.leer(s.evidencia)
    assert ev.salida == SERVIBLE
    assert ev.error == "aviso"
    assert ev.version_herramienta == "OpenSSL 3.5.5"
