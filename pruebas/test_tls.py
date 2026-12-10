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
