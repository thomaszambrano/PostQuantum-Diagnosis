"""Pruebas del almacén de evidencia y de la regla "sin evidencia no hay hallazgo"."""

import pytest

from pqd.auditoria import Auditoria
from pqd.evidencia import AlmacenDeEvidencia, Hallazgo


@pytest.fixture
def almacen(tmp_path):
    aud = Auditoria(tmp_path / "auditoria.jsonl")
    return AlmacenDeEvidencia(tmp_path / "evidencia", aud)


def test_un_hallazgo_sin_evidencia_es_un_error():
    with pytest.raises(ValueError, match="no entra al informe"):
        Hallazgo(
            clave="x",
            objetivo="ejemplo.com",
            titulo="t",
            severidad="alto",
            evidencia="",
        )


def test_rechaza_severidad_desconocida():
    with pytest.raises(ValueError, match="severidad desconocida"):
        Hallazgo(
            clave="x",
            objetivo="ejemplo.com",
            titulo="t",
            severidad="urgentisimo",
            evidencia="ev-1",
        )


def test_ordena_por_riesgo():
    def h(sev):
        return Hallazgo(
            clave=sev,
            objetivo="ejemplo.com",
            titulo=sev,
            severidad=sev,
            evidencia="ev-1",
        )

    desordenados = [h("bajo"), h("critico"), h("informativo"), h("alto")]
    orden = [x.clave for x in sorted(desordenados, key=lambda x: -x.orden)]
    assert orden == ["critico", "alto", "bajo", "informativo"]


def test_guarda_la_salida_cruda_y_la_puede_releer(almacen):
    ev = almacen.guardar(
        herramienta="openssl s_client",
        version_herramienta="OpenSSL 3.6.5",
        argumentos=["s_client", "-connect", "ejemplo.com:443"],
        objetivo="ejemplo.com",
        codigo_salida=0,
        salida="Negotiated TLS1.3 group: X25519MLKEM768\n",
        error="",
    )
    releida = almacen.leer(ev.identificador)
    assert releida.salida == ev.salida
    assert releida.version_herramienta == "OpenSSL 3.6.5"
    assert almacen.verificar(ev.identificador)


def test_detecta_evidencia_alterada(almacen):
    ev = almacen.guardar(
        herramienta="openssl s_client",
        version_herramienta="OpenSSL 3.6.5",
        argumentos=[],
        objetivo="ejemplo.com",
        codigo_salida=0,
        salida="original",
    )
    ruta = almacen.raiz / f"{ev.identificador}.json"
    ruta.write_text(
        ruta.read_text(encoding="utf-8").replace("original", "manipulada"),
        encoding="utf-8",
    )
    assert not almacen.verificar(ev.identificador)


def test_la_auditoria_referencia_la_evidencia_sin_copiarla(almacen):
    ev = almacen.guardar(
        herramienta="openssl s_client",
        version_herramienta="OpenSSL 3.6.5",
        argumentos=[],
        objetivo="ejemplo.com",
        codigo_salida=0,
        salida="secreto que no debe duplicarse",
    )
    entradas = almacen.auditoria.leer()
    assert entradas[0]["evidencia"] == ev.identificador
    assert "secreto" not in str(entradas)
