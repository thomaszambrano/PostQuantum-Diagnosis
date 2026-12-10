"""Pruebas de la revisión de un host. No tocan la red.

Lo que se verifica aquí es la respuesta al issue #20: un solo saludo leído
por los dos escáneres. El `openssl` que analiza el certificado se reemplaza
por una función que devuelve salidas fijas, así que los analizadores de
verdad corren sobre texto de verdad sin abrir una conexión.
"""

import subprocess
from datetime import date

import pytest

from pqd import revision
from pqd.alcance import Alcance, ControlDeAlcance, ViolacionDeAlcance
from pqd.auditoria import Auditoria
from pqd.escaneres import certificado as esc_certificado
from pqd.escaneres import saludo as esc_saludo
from pqd.escaneres import tls as esc_tls
from pqd.evidencia import AlmacenDeEvidencia

HOY = date(2026, 6, 1)

PEM = "-----BEGIN CERTIFICATE-----\nMIIBfalso\n-----END CERTIFICATE-----"

# Un saludo con las dos cosas que interesan: el grupo negociado, que lee el
# escáner de TLS, y la cadena, que lee el de certificados.
SALUDO_HIBRIDO = f"""CONNECTED(00000005)
---
Certificate chain
 0 s:CN=autorizado.com
   i:C=US, O=Let's Encrypt, CN=R3
{PEM}
---
Protocol: TLSv1.3
Negotiated TLS1.3 group: X25519MLKEM768
Peer signature type: RSA-PSS
Verify return code: 0 (ok)
---
"""

# Salida real de un saludo cortado: trae la línea de protocolo igual.
SALUDO_VACIO = """CONNECTED(00000005)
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

CAMPOS = (
    "subject=CN=autorizado.com\n"
    "issuer=C=US, O=Let's Encrypt, CN=R3\n"
    "notBefore=Mar  1 10:00:00 2026 GMT\n"
    "notAfter=Sep  1 10:00:00 2026 GMT\n"
)

TEXTO = """Certificate:
        Signature Algorithm: ecdsa-with-SHA256
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
            X509v3 Subject Alternative Name:
                DNS:autorizado.com, DNS:www.autorizado.com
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


def _openssl_local(monkeypatch):
    """Reemplaza el `openssl x509` de los dos escáneres. No hay red ni proceso."""

    def falso(argumentos, **k):
        if "-text" in argumentos:
            salida = TEXTO
        elif "-subject" in argumentos:
            salida = CAMPOS
        else:
            salida = ""
        return subprocess.CompletedProcess(argumentos, 0, salida, "")

    for modulo in (esc_tls, esc_certificado):
        monkeypatch.setattr(modulo.subprocess, "run", falso)
        monkeypatch.setattr(
            modulo, "shutil", type("s", (), {"which": staticmethod(lambda b: "/usr/bin/openssl")})
        )
    monkeypatch.setattr(
        esc_tls, "version_openssl", lambda b="openssl": ((3, 5, 5), "OpenSSL 3.5.5")
    )


def _saludos(monkeypatch, salidas):
    """Reemplaza la captura por una lista de salidas, una por intento."""
    hechas = []
    monkeypatch.setattr(
        esc_saludo, "exigir_herramienta", lambda b: ("/usr/bin/openssl", "OpenSSL 3.5.5")
    )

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

    monkeypatch.setattr(esc_saludo, "_una_captura", falsa)
    return hechas


def _revisar(entorno, monkeypatch, salidas=(SALUDO_HIBRIDO,)):
    ctl, alm = entorno
    _openssl_local(monkeypatch)
    hechas = _saludos(monkeypatch, list(salidas))
    r = revision.revisar_host("autorizado.com", ctl, alm, hoy=HOY, pausa=0)
    return r, hechas, alm


def test_un_solo_saludo_alimenta_los_dos_escaneres(entorno, monkeypatch):
    """La razón del issue #20: dos saludos pueden caer en nodos distintos de
    un balanceador y describir un host que nunca estuvo en ese estado."""
    r, hechas, _ = _revisar(entorno, monkeypatch)

    assert len(hechas) == 1
    assert r.tls.evidencia == r.certificado.evidencia == r.evidencia
    assert r.tls.clase_pqc == "hibrido"
    assert r.certificado.hoja is not None
    assert r.certificado.hoja.nombres == ("autorizado.com", "www.autorizado.com")


def test_las_dos_lecturas_salen_de_la_misma_evidencia(entorno, monkeypatch):
    r, _, alm = _revisar(entorno, monkeypatch)

    ev = alm.leer(r.evidencia)
    assert ev.salida == SALUDO_HIBRIDO
    assert alm.verificar(r.evidencia)


def test_los_hallazgos_de_los_dos_escaneres_salen_juntos_y_ordenados(entorno, monkeypatch):
    r, _, _ = _revisar(entorno, monkeypatch)
    hs = revision.hallazgos(r, hoy=HOY)
    claves = [h.clave for h in hs]

    assert any(c.startswith(("tls_", "pqc_")) for c in claves)
    assert any(c.startswith("cert_") for c in claves)
    assert "pqc_intercambio_resistente" in claves
    ordenes = [h.orden for h in hs]
    assert ordenes == sorted(ordenes, reverse=True)


def test_un_host_inalcanzable_no_informa_dos_veces_lo_mismo(entorno, monkeypatch):
    """El escáner de certificados diría lo mismo que el de TLS con otras
    palabras, y dos hallazgos para un mismo hecho inflan el informe."""
    r, hechas, _ = _revisar(entorno, monkeypatch, salidas=(SALUDO_VACIO,))
    hs = revision.hallazgos(r, hoy=HOY)

    assert not r.alcanzable
    assert len(hechas) == 3  # se reintentó, como manda la política
    # Un solo hallazgo de escáner. El otro cuenta los intentos, que es otro
    # hecho, no el mismo dicho dos veces.
    assert [h.clave for h in hs if h.clave.startswith(("tls_", "cert_", "pqc_"))] == [
        "tls_sin_respuesta"
    ]


def test_un_corte_no_se_informa_como_falta_de_respuesta(entorno, monkeypatch):
    """SALUDO_VACIO es una captura real de un host que aceptó la conexión y
    la cerró. Decir que "no respondió" apunta al diagnóstico equivocado."""
    r, _, _ = _revisar(entorno, monkeypatch, salidas=(SALUDO_VACIO,))
    h = next(x for x in revision.hallazgos(r, hoy=HOY) if x.clave == "tls_sin_respuesta")

    assert h.datos["saludo_cortado"] is True
    assert "cerró" in h.detalle
    assert "no respondió" not in h.detalle


def test_tres_intentos_cortados_dejan_dicho_que_se_intento(entorno, monkeypatch):
    """Sin esto el informe no distingue un host que nadie revisó de uno que
    se revisó tres veces sin obtener datos."""
    r, hechas, _ = _revisar(entorno, monkeypatch, salidas=(SALUDO_VACIO,))
    hs = revision.hallazgos(r, hoy=HOY)
    h = next(x for x in hs if x.clave == "host_sin_saludo_tras_varios_intentos")

    assert len(hechas) == 3
    assert not r.saludo.intermitente  # nunca respondió, no es intermitencia
    assert h.severidad == "informativo"
    assert h.datos["intentos"] == 3
    assert len(h.datos["evidencias"]) == 3
    assert "no dice nada" in h.detalle
    # Y no se cuela el hallazgo del host que sí respondió.
    assert "host_saludo_intermitente" not in {x.clave for x in hs}


def test_un_host_intermitente_lo_dice_sin_dudar_de_los_hallazgos(entorno, monkeypatch):
    """Los hallazgos salen de la captura que respondió, así que son válidos;
    lo que se informa aparte es que el host corta conexiones."""
    r, hechas, _ = _revisar(entorno, monkeypatch, salidas=(SALUDO_VACIO, SALUDO_HIBRIDO))
    hs = revision.hallazgos(r, hoy=HOY)
    h = next(x for x in hs if x.clave == "host_saludo_intermitente")

    assert len(hechas) == 2
    assert r.saludo.intermitente
    assert h.severidad == "informativo"
    assert "disponibilidad" in h.detalle
    assert h.datos["intentos"] == 2
    assert len(h.datos["evidencias"]) == 2
    # Y los hallazgos del host siguen ahí.
    assert any(c.startswith("cert_") for c in (x.clave for x in hs))


def test_un_host_que_responde_de_una_no_genera_el_hallazgo_intermitente(entorno, monkeypatch):
    r, _, _ = _revisar(entorno, monkeypatch)
    assert "host_saludo_intermitente" not in {h.clave for h in revision.hallazgos(r, hoy=HOY)}


def test_todo_hallazgo_de_la_revision_lleva_evidencia(entorno, monkeypatch):
    for salidas in ((SALUDO_HIBRIDO,), (SALUDO_VACIO,), (SALUDO_VACIO, SALUDO_HIBRIDO)):
        r, _, _ = _revisar(entorno, monkeypatch, salidas=salidas)
        hs = revision.hallazgos(r, hoy=HOY)
        assert hs
        for h in hs:
            assert h.evidencia


def test_ningun_hallazgo_de_la_revision_afirma_que_el_host_es_seguro(entorno, monkeypatch):
    prohibidas = ("es seguro", "está seguro", "garantiza", "inmune", "certificamos")
    for salidas in ((SALUDO_HIBRIDO,), (SALUDO_VACIO,), (SALUDO_VACIO, SALUDO_HIBRIDO)):
        r, _, _ = _revisar(entorno, monkeypatch, salidas=salidas)
        for h in revision.hallazgos(r, hoy=HOY):
            texto = f"{h.titulo} {h.detalle} {h.recomendacion}".lower()
            for frase in prohibidas:
                assert frase not in texto


def test_una_revision_no_puede_empezar_fuera_del_alcance(entorno, monkeypatch):
    """El alcance se valida antes de buscar la herramienta y antes de conectar."""
    ctl, alm = entorno

    def no_debe_llamarse(*a, **k):
        raise AssertionError("se buscó openssl antes de validar el alcance")

    monkeypatch.setattr(esc_saludo, "exigir_herramienta", no_debe_llamarse)
    monkeypatch.setattr(esc_saludo, "_una_captura", no_debe_llamarse)
    with pytest.raises(ViolacionDeAlcance):
        revision.revisar_host("ajeno.com", ctl, alm, hoy=HOY)


def test_el_alcance_queda_registrado_una_sola_vez_por_revision(entorno, monkeypatch):
    """Una revisión es una comprobación de alcance, no dos: es la ventaja de
    capturar una vez."""
    r, _, alm = _revisar(entorno, monkeypatch)
    comprobaciones = [
        e for e in alm.auditoria.leer() if e["accion"] == "comprobacion_de_alcance"
    ]
    assert len(comprobaciones) == 1
    assert r.objetivo == "autorizado.com"


def test_los_dos_escaneres_capturan_con_la_misma_politica(entorno, monkeypatch):
    """`tls.revisar` y `certificado.revisar` ya no abren su propia conexión:
    las dos pasan por `saludo.capturar`, así que un host que corta el saludo
    recibe reintentos en los dos casos y no en uno solo."""
    ctl, alm = entorno
    _openssl_local(monkeypatch)

    for modulo in (esc_tls, esc_certificado):
        hechas = _saludos(monkeypatch, [SALUDO_VACIO, SALUDO_HIBRIDO])
        r = modulo.revisar("autorizado.com", ctl, alm, hoy=HOY, pausa=0)
        assert len(hechas) == 2, modulo.__name__
        assert r.alcanzable, modulo.__name__
        assert r.evidencia


def test_una_revision_por_separado_gasta_dos_saludos(entorno, monkeypatch):
    """La razón de ser de `revisar_host`: llamar a los dos escáneres por
    separado funciona, pero son dos conversaciones distintas con el host y
    nada garantiza que describan el mismo estado."""
    ctl, alm = entorno
    _openssl_local(monkeypatch)
    hechas = _saludos(monkeypatch, [SALUDO_HIBRIDO])

    esc_tls.revisar("autorizado.com", ctl, alm, hoy=HOY, pausa=0)
    esc_certificado.revisar("autorizado.com", ctl, alm, hoy=HOY, pausa=0)
    por_separado = len(hechas)

    hechas.clear()
    revision.revisar_host("autorizado.com", ctl, alm, hoy=HOY, pausa=0)

    assert por_separado == 2
    assert len(hechas) == 1
