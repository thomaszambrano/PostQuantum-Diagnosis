"""Pruebas del escáner TLS. No tocan la red: solo clasificación y parseo."""

import pytest

from pqd.escaneres.tls import (
    OPENSSL_MINIMO,
    HerramientaInsuficiente,
    ResultadoTLS,
    _clasificar,
    firma_es_pq,
    hallazgos,
    version_openssl,
)


def resultado(**cambios):
    base = dict(
        objetivo="ejemplo.com",
        alcanzable=True,
        protocolo="TLSv1.3",
        grupo="X25519MLKEM768",
        firma_par="ecdsa_secp256r1_sha256",
        firma_certificado="ecdsa-with-SHA256",
        clase_pqc="hibrido",
        evidencia="ev-1",
    )
    return ResultadoTLS(**{**base, **cambios})


@pytest.mark.parametrize(
    "grupo,esperado",
    [
        ("X25519MLKEM768", "hibrido"),
        ("x25519mlkem768", "hibrido"),
        ("SecP256r1MLKEM768", "hibrido"),
        ("X25519Kyber768Draft00", "hibrido"),
        ("MLKEM768", "pq_puro"),
        ("X25519", "clasico"),
        ("P-256", "clasico"),
        ("prime256v1", "clasico"),
        (None, "desconocido"),
    ],
)
def test_clasifica_el_grupo(grupo, esperado):
    assert _clasificar(grupo) == esperado


@pytest.mark.parametrize(
    "firma,esperado",
    [
        ("mldsa65", True),
        ("ML-DSA-44", True),
        ("dilithium3", True),
        ("SLH-DSA-SHA2-128s", True),
        ("falcon512", True),
        ("ecdsa-with-SHA256", False),
        ("sha256WithRSAEncryption", False),
        ("ed25519", False),
        (None, False),
    ],
)
def test_reconoce_firmas_poscuanticas(firma, esperado):
    assert firma_es_pq(firma) is esperado


@pytest.mark.entorno
def test_la_version_instalada_cumple_el_minimo():
    """Si esto falla, el producto daría falsos negativos (doc 03)."""
    version, _ = version_openssl()
    assert version >= OPENSSL_MINIMO, (
        f"openssl {version} informaría como clásico un servidor híbrido"
    )


def test_hibrido_no_genera_hallazgo_de_riesgo():
    claves = {h.clave for h in hallazgos(resultado())}
    assert "pqc_intercambio_resistente" in claves
    assert "pqc_intercambio_clasico" not in claves


def test_clasico_genera_hallazgo_de_riesgo():
    hs = hallazgos(resultado(grupo="X25519", clase_pqc="clasico"))
    clasico = next(h for h in hs if h.clave == "pqc_intercambio_clasico")
    assert clasico.severidad == "medio"
    assert "decrypt later" in clasico.detalle


def test_sin_tls_1_3_se_informa_la_imposibilidad():
    claves = {
        h.clave
        for h in hallazgos(
            resultado(protocolo="TLSv1.2", grupo=None, clase_pqc="desconocido")
        )
    }
    assert "tls_sin_1_3" in claves


def test_nunca_queda_en_silencio_sobre_lo_poscuantico():
    """Hueco encontrado en la prueba de humo: un host alcanzable sin
    clasificación no puede salir del escáner sin ningún hallazgo PQC."""
    for caso in (
        resultado(),
        resultado(grupo="X25519", clase_pqc="clasico"),
        resultado(grupo=None, clase_pqc="desconocido"),
        resultado(protocolo="TLSv1.2", grupo=None, clase_pqc="desconocido"),
    ):
        hs = hallazgos(caso)
        assert any(
            h.clave.startswith("pqc_") or h.clave == "tls_sin_1_3" for h in hs
        ), f"silencio poscuántico en {caso}"


def test_host_inalcanzable_no_afirma_nada():
    hs = hallazgos(
        resultado(
            alcanzable=False,
            protocolo=None,
            grupo=None,
            firma_par=None,
            firma_certificado=None,
            clase_pqc="desconocido",
        )
    )
    assert [h.clave for h in hs] == ["tls_sin_respuesta"]
    assert hs[0].severidad == "informativo"


def test_todo_hallazgo_lleva_evidencia():
    for h in hallazgos(resultado()):
        assert h.evidencia


@pytest.mark.parametrize(
    "centinela", ["<NULL>", "NULL", "(null)", "none", "(NONE)", "-", "unknown", " <null> "]
)
def test_un_centinela_de_openssl_no_se_toma_por_grupo_clasico(centinela):
    """Bug encontrado contra un host real: openssl informó "<NULL>" como grupo
    negociado y se clasificaba como clásico, afirmando una exposición que no
    se había observado."""
    assert _clasificar(centinela) == "desconocido"


def test_un_grupo_indeterminado_no_genera_hallazgo_de_exposicion():
    claves = {h.clave for h in hallazgos(resultado(grupo="<NULL>", clase_pqc="desconocido"))}
    assert "pqc_intercambio_clasico" not in claves
    assert "pqc_indeterminado" in claves


# --- La herramienta insuficiente debe bloquear, no avisar ---------------


@pytest.mark.parametrize("vieja", [(3, 0, 13), (3, 4, 9), (1, 1, 1), (3, 0, 0)])
def test_se_niega_a_correr_con_openssl_por_debajo_del_minimo(monkeypatch, vieja):
    """La propiedad que de verdad importa: con una herramienta que daría
    falsos negativos, el escáner no corre. Comprobar la versión de la máquina
    local no sirve en un CI, donde el runner no es la máquina del operador."""
    from pqd.escaneres import tls as mod

    monkeypatch.setattr(
        mod, "version_openssl", lambda b="openssl": (vieja, f"OpenSSL {vieja}")
    )
    with pytest.raises(HerramientaInsuficiente, match="se requiere 3.5.0"):
        mod.exigir_herramienta("openssl")


@pytest.mark.parametrize("nueva", [(3, 5, 0), (3, 6, 5), (4, 0, 0)])
def test_acepta_openssl_desde_el_minimo(monkeypatch, nueva):
    from pqd.escaneres import tls as mod

    monkeypatch.setattr(
        mod, "version_openssl", lambda b="openssl": (nueva, f"OpenSSL {nueva}")
    )
    monkeypatch.setattr(mod.shutil, "which", lambda b: f"/usr/bin/{b}")
    ruta, texto = mod.exigir_herramienta("openssl")
    assert ruta == "/usr/bin/openssl"
    assert "OpenSSL" in texto


def test_falla_si_no_encuentra_el_binario(monkeypatch):
    from pqd.escaneres import tls as mod

    monkeypatch.setattr(mod.shutil, "which", lambda b: None)
    with pytest.raises(HerramientaInsuficiente, match="no se encontró"):
        mod.version_openssl("openssl")


def test_un_escaneo_no_puede_empezar_fuera_del_alcance(monkeypatch, tmp_path):
    """El orden importa: el alcance se valida ANTES de comprobar la
    herramienta y antes de cualquier conexión."""
    from datetime import date

    from pqd.alcance import Alcance, ControlDeAlcance, ViolacionDeAlcance
    from pqd.auditoria import Auditoria
    from pqd.escaneres import tls as mod
    from pqd.evidencia import AlmacenDeEvidencia

    alcance = Alcance(
        cliente="X",
        autorizacion="C",
        responsable="r@x.co",
        valido_desde=date(2026, 1, 1),
        valido_hasta=date(2026, 12, 31),
        dominios=("autorizado.com",),
    )
    aud = Auditoria(tmp_path / "aud.jsonl")
    ctl = ControlDeAlcance(alcance, aud)
    alm = AlmacenDeEvidencia(tmp_path / "ev", aud)

    def no_debe_llamarse(*a, **k):
        raise AssertionError("se comprobó la herramienta antes del alcance")

    from pqd.escaneres import saludo as mod_saludo

    monkeypatch.setattr(mod, "exigir_herramienta", no_debe_llamarse)
    monkeypatch.setattr(mod_saludo, "exigir_herramienta", no_debe_llamarse)
    monkeypatch.setattr(mod_saludo, "_una_captura", no_debe_llamarse)
    with pytest.raises(ViolacionDeAlcance):
        mod.revisar("ajeno.com", ctl, alm, hoy=date(2026, 6, 1))


# --- un saludo cortado no es un host alcanzable ---------------------------


def test_un_saludo_cortado_no_se_informa_como_alcanzable():
    """Salida real de self-signed.badssl.com: openssl imprime
    `Protocol: TLSv1.3` y `Negotiated TLS1.3 group: <NULL>` aunque el host
    cerró sin entregar nada. El escáner informaba un host alcanzable con
    intercambio indeterminado, que es una afirmación sobre una conversación
    que no ocurrió."""
    from pqd.escaneres import tls as mod

    salida = """CONNECTED(00000005)
---
no peer certificate available
---
Negotiated TLS1.3 group: <NULL>
---
SSL handshake has read 0 bytes and written 1553 bytes
---
New, (NONE), Cipher is (NONE)
Protocol: TLSv1.3
Verify return code: 0 (ok)
---
"""
    r = mod.analizar_saludo(salida, "cortado.ejemplo.com", "ev-1")

    assert r.protocolo == "TLSv1.3"
    assert not r.alcanzable
    assert [h.clave for h in mod.hallazgos(r)] == ["tls_sin_respuesta"]


def test_el_corte_y_el_silencio_no_se_informan_igual():
    """Un host que acepta y cierra no es un host que no contesta: el primero
    habla TLS y el segundo puede no ofrecer HTTPS en el puerto. Informarlos
    con el mismo texto manda al cliente a revisar lo que no es."""
    from pqd.escaneres import tls as mod

    cortado = mod.hallazgos(
        resultado(
            alcanzable=False,
            protocolo="TLSv1.3",
            grupo=None,
            firma_par=None,
            firma_certificado=None,
            clase_pqc="desconocido",
            saludo_cortado=True,
        )
    )[0]
    silencio = mod.hallazgos(
        resultado(
            alcanzable=False,
            protocolo=None,
            grupo=None,
            firma_par=None,
            firma_certificado=None,
            clase_pqc="desconocido",
        )
    )[0]

    assert cortado.clave == silencio.clave == "tls_sin_respuesta"
    assert cortado.detalle != silencio.detalle
    assert cortado.datos["saludo_cortado"] is True
    assert silencio.datos["saludo_cortado"] is False
    # Ninguno de los dos afirma nada de la criptografia del host.
    assert "cerró" in cortado.detalle and "no se afirma nada" in cortado.detalle.lower()
    assert "no respondió" in silencio.detalle
