"""Pruebas del módulo de alcance.

Si alguna de estas falla, la regla no negociable del plan deja de cumplirse:
nada se revisa fuera de la lista de dominios autorizados.
"""

from datetime import date
from pathlib import Path

import pytest

from pqd.alcance import (
    Alcance,
    ControlDeAlcance,
    ErrorDeAlcance,
    ViolacionDeAlcance,
    normalizar,
)
from pqd.auditoria import Auditoria

RAIZ = Path(__file__).resolve().parent.parent
HOY = date(2026, 6, 1)


@pytest.fixture
def control(tmp_path):
    alcance = Alcance.desde_archivo(RAIZ / "alcances" / "ejemplo.toml")
    return ControlDeAlcance(alcance, Auditoria(tmp_path / "auditoria.jsonl"))


# --- Normalización -------------------------------------------------------


@pytest.mark.parametrize(
    "entrada,esperado",
    [
        ("EJEMPLO.com", "ejemplo.com"),
        ("ejemplo.com.", "ejemplo.com"),
        ("  ejemplo.com  ", "ejemplo.com"),
        ("sub.EJEMPLO.com.", "sub.ejemplo.com"),
        ("exämple.com", "xn--exmple-cua.com"),
    ],
)
def test_normaliza(entrada, esperado):
    assert normalizar(entrada) == esperado


@pytest.mark.parametrize(
    "entrada",
    [
        "",
        "   ",
        "https://ejemplo.com",
        "ejemplo.com/ruta",
        "ejemplo.com:443",
        "usuario@ejemplo.com",
        "ejemplo.com?x=1",
        "*.ejemplo.com",
        "ejemplo con espacio.com",
        "localhost",
        "192.168.1.1",
        "2001:db8::1",
        "-ejemplo.com",
        "ejemplo-.com",
        "a" * 64 + ".com",
    ],
)
def test_rechaza_lo_que_no_es_nombre_de_host(entrada):
    with pytest.raises(ErrorDeAlcance):
        normalizar(entrada)


# --- Cobertura de dominios ----------------------------------------------


def test_permite_dominio_exacto(control):
    assert control.exigir("ejemplo.com", hoy=HOY) == "ejemplo.com"
    assert control.exigir("correo.ejemplo.co", hoy=HOY) == "correo.ejemplo.co"


def test_permite_subdominio_por_comodin(control):
    assert control.exigir("www.ejemplo.com", hoy=HOY) == "www.ejemplo.com"
    assert control.exigir("a.b.ejemplo.com", hoy=HOY) == "a.b.ejemplo.com"


def test_niega_dominio_ajeno(control):
    with pytest.raises(ViolacionDeAlcance):
        control.exigir("otraempresa.com", hoy=HOY)


def test_el_comodin_no_se_puede_eludir_con_un_sufijo(control):
    """El ataque clásico: un dominio del atacante que contiene el autorizado."""
    for intento in (
        "ejemplo.com.atacante.com",
        "www.ejemplo.com.atacante.com",
        "noejemplo.com",
        "ejemplo.como",
    ):
        with pytest.raises(ViolacionDeAlcance):
            control.exigir(intento, hoy=HOY)


def test_el_comodin_no_cubre_la_raiz_por_si_solo():
    alcance = Alcance(
        cliente="X",
        autorizacion="C",
        responsable="r@x.co",
        valido_desde=date(2026, 1, 1),
        valido_hasta=date(2026, 12, 31),
        comodines=("solocomodin.com",),
    )
    assert alcance.cubre("www.solocomodin.com")
    assert not alcance.cubre("solocomodin.com")


# --- Ventana temporal del contrato --------------------------------------


@pytest.mark.parametrize("dia", [date(2025, 12, 31), date(2027, 1, 1)])
def test_niega_fuera_de_la_ventana_autorizada(control, dia):
    with pytest.raises(ViolacionDeAlcance, match="ventana autorizada"):
        control.exigir("ejemplo.com", hoy=dia)


# --- Validación del archivo de alcance ----------------------------------


def test_exige_los_campos_del_contrato(tmp_path):
    ruta = tmp_path / "parcial.toml"
    ruta.write_text('cliente = "X"\ndominios = ["x.com"]\n', encoding="utf-8")
    with pytest.raises(ErrorDeAlcance, match="faltan campos"):
        Alcance.desde_archivo(ruta)


def test_rechaza_alcance_sin_dominios(tmp_path):
    ruta = tmp_path / "vacio.toml"
    ruta.write_text(
        'cliente = "X"\nautorizacion = "C"\nresponsable = "r@x.co"\n'
        "valido_desde = 2026-01-01\nvalido_hasta = 2026-12-31\ndominios = []\n",
        encoding="utf-8",
    )
    with pytest.raises(ErrorDeAlcance, match="ningún dominio"):
        Alcance.desde_archivo(ruta)


def test_rechaza_ventana_invertida(tmp_path):
    ruta = tmp_path / "invertido.toml"
    ruta.write_text(
        'cliente = "X"\nautorizacion = "C"\nresponsable = "r@x.co"\n'
        "valido_desde = 2026-12-31\nvalido_hasta = 2026-01-01\n"
        'dominios = ["x.com"]\n',
        encoding="utf-8",
    )
    with pytest.raises(ErrorDeAlcance, match="termina antes de empezar"):
        Alcance.desde_archivo(ruta)


# --- Registro de auditoría ----------------------------------------------


def test_registra_tanto_lo_permitido_como_lo_denegado(control):
    control.exigir("ejemplo.com", hoy=HOY)
    with pytest.raises(ViolacionDeAlcance):
        control.exigir("otraempresa.com", hoy=HOY)
    with pytest.raises(ErrorDeAlcance):
        control.exigir("https://ejemplo.com", hoy=HOY)

    entradas = control.auditoria.leer()
    assert len(entradas) == 3
    assert [e["permitido"] for e in entradas] == [True, False, False]
    assert all(e["accion"] == "comprobacion_de_alcance" for e in entradas)
    # Cada entrada debe poder vincularse al documento de autorización.
    assert all(e["autorizacion"] for e in entradas)


# --- Ramas de validacion que faltaban por cubrir ------------------------


def test_rechaza_una_fecha_que_no_es_fecha(tmp_path):
    ruta = tmp_path / "fecha_texto.toml"
    ruta.write_text(
        'cliente = "X"\nautorizacion = "C"\nresponsable = "r@x.co"\n'
        'valido_desde = "2026-01-01"\nvalido_hasta = 2026-12-31\n'
        'dominios = ["x.com"]\n',
        encoding="utf-8",
    )
    with pytest.raises(ErrorDeAlcance, match="debe ser una fecha"):
        Alcance.desde_archivo(ruta)


def test_rechaza_una_entrada_de_dominio_que_no_es_texto(tmp_path):
    ruta = tmp_path / "dominio_numero.toml"
    ruta.write_text(
        'cliente = "X"\nautorizacion = "C"\nresponsable = "r@x.co"\n'
        "valido_desde = 2026-01-01\nvalido_hasta = 2026-12-31\n"
        "dominios = [8080]\n",
        encoding="utf-8",
    )
    with pytest.raises(ErrorDeAlcance, match="entrada de dominio inválida"):
        Alcance.desde_archivo(ruta)


def test_permitido_responde_sin_lanzar_excepcion(control):
    assert control.permitido("ejemplo.com", hoy=HOY) is True
    assert control.permitido("otraempresa.com", hoy=HOY) is False
    assert control.permitido("https://ejemplo.com", hoy=HOY) is False
    assert control.permitido("ejemplo.com", hoy=date(2030, 1, 1)) is False
    # Incluso respondiendo sin excepción, toda consulta queda registrada.
    assert len(control.auditoria.leer()) == 4
