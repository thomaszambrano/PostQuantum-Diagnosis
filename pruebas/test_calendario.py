"""Pruebas del calendario de revisiones (issue #17).

Lo que cuidan, en orden de importancia:

1. Que ninguna revisión quede programada fuera de la ventana autorizada, ni un
   día antes ni uno después.
2. Que una autorización vencida no produzca una revisión tardía.
3. Que una frecuencia que el producto no sabe calcular falle al armar el
   calendario, y no se convierta en "mensual" por defecto.
4. Que un comodín no se presente como si fuera una lista de hosts.
"""

from __future__ import annotations

from datetime import date

import pytest

from pqd.alcance import Alcance, ErrorDeAlcance
from pqd.auditoria import Auditoria
from pqd.calendario import FRECUENCIAS, Calendario, RevisionProgramada, sumar_meses

CLIENTE = "Empresa de Ejemplo S.A.S."


def alcance(
    *,
    desde: date = date(2026, 1, 1),
    hasta: date = date(2026, 12, 31),
    frecuencia: str = "mensual",
    dominios: tuple[str, ...] = ("ejemplo.com",),
    comodines: tuple[str, ...] = (),
) -> Alcance:
    return Alcance(
        cliente=CLIENTE,
        autorizacion="CONTRATO-2026-001",
        responsable="nombre@ejemplo.com",
        valido_desde=desde,
        valido_hasta=hasta,
        dominios=dominios,
        comodines=comodines,
        frecuencia=frecuencia,
    )


def calendario(**kw) -> Calendario:
    return Calendario.desde_alcance(alcance(**kw))


# --- La ventana manda ---------------------------------------------------------


def test_ninguna_revision_queda_fuera_de_la_ventana_autorizada():
    for frecuencia in FRECUENCIAS:
        c = calendario(frecuencia=frecuencia)
        assert c.revisiones, frecuencia
        for r in c.revisiones:
            assert c.alcance.valido_desde <= r.fecha <= c.alcance.valido_hasta
            assert c.alcance.vigente(r.fecha)


def test_la_primera_revision_es_el_primer_dia_autorizado():
    c = calendario(desde=date(2026, 3, 15))
    assert c.revisiones[0].fecha == date(2026, 3, 15)
    assert c.revisiones[0].numero == 1


def test_una_revision_que_caeria_despues_del_vencimiento_no_se_programa():
    c = calendario(desde=date(2026, 1, 1), hasta=date(2026, 3, 30))
    assert [r.fecha for r in c.revisiones] == [
        date(2026, 1, 1),
        date(2026, 2, 1),
        date(2026, 3, 1),
    ]


def test_cada_frecuencia_cuenta_los_meses_que_dice():
    assert len(calendario(frecuencia="mensual").revisiones) == 12
    assert len(calendario(frecuencia="bimestral").revisiones) == 6
    assert len(calendario(frecuencia="trimestral").revisiones) == 4
    assert len(calendario(frecuencia="semestral").revisiones) == 2
    assert len(calendario(frecuencia="anual").revisiones) == 1


def test_las_revisiones_se_numeran_en_orden_y_sin_huecos():
    c = calendario(frecuencia="trimestral")
    assert [r.numero for r in c.revisiones] == [1, 2, 3, 4]
    assert [r.fecha for r in c.revisiones] == [
        date(2026, 1, 1),
        date(2026, 4, 1),
        date(2026, 7, 1),
        date(2026, 10, 1),
    ]
    assert c.revisiones[0].etiqueta == "revisión 1 del 2026-01-01"


# --- Los días que no existen --------------------------------------------------


def test_un_31_de_enero_no_salta_al_1_de_marzo():
    """Recortar al último día del mes; adelantar moveria la revisión de mes."""
    assert sumar_meses(date(2026, 1, 31), 1) == date(2026, 2, 28)
    assert sumar_meses(date(2028, 1, 31), 1) == date(2028, 2, 29)
    assert sumar_meses(date(2026, 3, 31), 1) == date(2026, 4, 30)


def test_el_recorte_de_un_mes_corto_no_arrastra_a_los_siguientes():
    """Las fechas se calculan desde el origen, no una sobre otra."""
    c = calendario(desde=date(2026, 1, 31), hasta=date(2026, 5, 31))
    assert [r.fecha for r in c.revisiones] == [
        date(2026, 1, 31),
        date(2026, 2, 28),
        date(2026, 3, 31),
        date(2026, 4, 30),
        date(2026, 5, 31),
    ]


def test_sumar_meses_cruza_el_anio():
    assert sumar_meses(date(2026, 11, 15), 3) == date(2027, 2, 15)
    assert sumar_meses(date(2026, 12, 31), 12) == date(2027, 12, 31)


# --- La frecuencia la fija el contrato -----------------------------------------


def test_una_frecuencia_desconocida_falla_antes_de_cualquier_conexion():
    with pytest.raises(ErrorDeAlcance, match="frecuencia desconocida"):
        calendario(frecuencia="cuando se pueda")


def test_una_frecuencia_desconocida_no_se_convierte_en_mensual():
    with pytest.raises(ErrorDeAlcance, match="No se asume 'mensual'"):
        calendario(frecuencia="quincenal")


# --- Qué toca y cuándo ----------------------------------------------------------


def test_la_proxima_es_la_primera_que_no_pasó():
    c = calendario()
    assert c.proxima(date(2026, 3, 15)).fecha == date(2026, 4, 1)
    assert c.dias_para_la_proxima(date(2026, 3, 15)) == 17
    assert c.proxima(date(2026, 4, 1)).fecha == date(2026, 4, 1)
    assert c.dias_para_la_proxima(date(2026, 4, 1)) == 0


def test_con_la_ventana_cerrada_no_hay_proxima_ni_dias():
    c = calendario()
    assert c.proxima(date(2027, 1, 1)) is None
    assert c.dias_para_la_proxima(date(2027, 1, 1)) is None


def test_toca_hoy_solo_el_dia_que_toca():
    c = calendario()
    assert c.toca_hoy(date(2026, 5, 1)) is True
    assert c.toca_hoy(date(2026, 5, 2)) is False


def test_las_atrasadas_son_las_que_pasaron_y_nadie_corrio():
    c = calendario()
    hechas = (date(2026, 1, 1), date(2026, 2, 1))
    atrasadas = c.atrasadas(date(2026, 4, 15), hechas=hechas)
    assert [r.fecha for r in atrasadas] == [date(2026, 3, 1), date(2026, 4, 1)]


def test_sin_saber_que_se_corrio_el_calendario_no_supone_que_se_corrio():
    """`hechas` viene de afuera: este módulo no inventa un historial."""
    c = calendario()
    assert len(c.atrasadas(date(2026, 4, 15))) == 4  # enero a abril, ninguna dada por hecha
    assert c.atrasadas(date(2026, 1, 1)) == ()


def test_la_revision_de_hoy_no_cuenta_como_atrasada():
    c = calendario()
    assert all(r.fecha != date(2026, 3, 1) for r in c.atrasadas(date(2026, 3, 1)))


# --- La autorización vencida ------------------------------------------------------


def test_una_autorizacion_vencida_no_programa_una_revision_tardia():
    c = calendario()
    assert c.vencida(date(2027, 1, 1)) is True
    assert c.proxima(date(2027, 1, 1)) is None
    texto = c.markdown(date(2027, 1, 1))
    assert "Autorización vencida" in texto
    assert "no se arregla con una revisión tardía" in texto
    assert "la próxima" not in texto


def test_el_calendario_avisa_con_un_periodo_de_antelacion():
    c = calendario()
    assert c.renovacion_pendiente(date(2026, 6, 1)) is False
    assert c.renovacion_pendiente(date(2026, 12, 1)) is True
    texto = c.markdown(date(2026, 12, 1))
    assert "La autorización se acaba dentro de un periodo" in texto
    assert "sin más aviso que este" in texto


def test_el_aviso_de_renovacion_usa_el_periodo_de_la_frecuencia():
    """Un contrato trimestral necesita avisar tres meses antes, no uno."""
    c = calendario(frecuencia="trimestral")
    assert c.renovacion_pendiente(date(2026, 10, 15)) is True
    assert c.renovacion_pendiente(date(2026, 6, 1)) is False


def test_una_autorizacion_vencida_tambien_tiene_la_renovacion_pendiente():
    assert calendario().renovacion_pendiente(date(2028, 1, 1)) is True


# --- Un comodín no es un objetivo ---------------------------------------------------


def test_un_comodin_no_se_presenta_como_una_lista_de_hosts():
    c = calendario(dominios=("ejemplo.com",), comodines=("ejemplo.com",))
    assert c.objetivos == ("ejemplo.com",)
    assert c.comodines_sin_enumerar == ("ejemplo.com",)
    aviso = " ".join(c.advertencias)
    assert "*.ejemplo.com" in aviso
    assert "nadie enumeró" in aviso
    assert "alguien tiene que nombrarlos" in aviso


def test_un_alcance_de_puros_comodines_dice_que_no_tiene_que_revisar():
    c = calendario(dominios=(), comodines=("ejemplo.com",))
    assert c.objetivos == ()
    aviso = " ".join(c.advertencias)
    assert "no lista ningún dominio explícito" in aviso
    assert "Ningún dominio explícito" in c.markdown(date(2026, 1, 1))


def test_sin_comodines_no_hay_advertencia_de_comodines():
    assert calendario().advertencias == ()


def test_una_ventana_de_un_solo_periodo_dice_que_no_hay_con_que_comparar():
    c = calendario(hasta=date(2026, 1, 20))
    assert len(c.revisiones) == 1
    aviso = " ".join(c.advertencias)
    assert "línea de base" in aviso
    assert "no hay con qué comparar" in aviso
    assert "Lo que este calendario no cubre" in c.markdown(date(2026, 1, 1))


# --- El calendario no autoriza nada ---------------------------------------------------


def test_el_calendario_dice_que_no_autoriza_por_si_mismo():
    texto = calendario().markdown(date(2026, 1, 1))
    assert "no autoriza nada por sí mismo" in texto
    assert "vuelve a pasar por el control de alcance" in texto


def test_el_calendario_no_sabe_escanear():
    """No hay forma de que este módulo abra una conexión."""
    import pqd.calendario as mod

    texto = open(mod.__file__, encoding="utf-8").read()
    for sospechoso in ("subprocess", "socket", "revisar_host", "import ssl"):
        assert sospechoso not in texto


def test_el_markdown_marca_cual_es_la_proxima():
    texto = calendario().markdown(date(2026, 3, 15))
    assert "2026-04-01 — revisión 4 ← la próxima" in texto
    assert "2026-03-01 — revisión 3\n" in texto


# --- Lo que lee quien lo ejecuta ---------------------------------------------------------


def test_el_resumen_trae_lo_que_el_programador_necesita():
    c = calendario(frecuencia="trimestral", comodines=("ejemplo.com",))
    r = c.resumen(date(2026, 3, 15))
    assert r["cliente"] == CLIENTE
    assert r["autorizacion"] == "CONTRATO-2026-001"
    assert r["frecuencia"] == "trimestral"
    assert r["ventana"] == ["2026-01-01", "2026-12-31"]
    assert r["revisiones"] == 4
    assert r["objetivos"] == ["ejemplo.com"]
    assert r["comodines_sin_enumerar"] == ["ejemplo.com"]
    assert r["proxima"] == "2026-04-01"
    assert r["dias_para_la_proxima"] == 17
    assert r["vencida"] is False
    assert r["renovacion_pendiente"] is False
    assert len(r["advertencias"]) == 1
    assert c.cada_cuantos_meses == 3


def test_el_resumen_de_una_autorizacion_vencida_no_inventa_una_proxima():
    r = calendario().resumen(date(2027, 6, 1))
    assert r["proxima"] is None
    assert r["dias_para_la_proxima"] is None
    assert r["vencida"] is True


def test_el_calendario_queda_en_la_bitacora(tmp_path):
    bitacora = Auditoria(tmp_path / "auditoria.jsonl")
    entrada = calendario().registrar_en(bitacora, hoy=date(2026, 3, 15))
    assert entrada["accion"] == "calendario"
    assert entrada["cliente"] == CLIENTE
    assert entrada["proxima"] == "2026-04-01"
    assert len(bitacora.leer()) == 1


def test_una_revision_programada_dice_de_que_autorizacion_sale():
    r = calendario().revisiones[0]
    assert isinstance(r, RevisionProgramada)
    assert r.cliente == CLIENTE
    assert r.autorizacion == "CONTRATO-2026-001"
