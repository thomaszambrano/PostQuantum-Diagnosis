"""Pruebas del borrador mensual y su aprobación (issue #19).

Lo que cuidan, en orden de importancia:

1. Que nada salga al cliente sin que una persona lo apruebe, salvo donde otra
   persona autorizó por escrito que esa clase de alerta salga sola.
2. Que la relajación sea por clase y nunca en bloque: tener una clase en
   automático no pone en automático a las demás, y tres casos no se relajan
   nunca.
3. Que un mensaje aprobado no arrastre un informe sin aprobar.
4. Que el mensaje no afirme lo que no se midió.
"""

from __future__ import annotations

import re

import pytest

from pqd import __version__
from pqd import mensual as mod
from pqd.alerta import CLASES_DE_ALERTA, Alerta, Decision, Descarte
from pqd.auditoria import Auditoria
from pqd.evidencia import Hallazgo
from pqd.informe import Informe, SinAprobacion
from pqd.mensual import (
    CLASES_RELAJABLES,
    NO_SE_RELAJAN,
    PRIMERA_REVISION,
    SIN_CAMBIOS,
    BorradorMensual,
    Politica,
    Relajacion,
)

CLIENTE = "Empresa de Ejemplo S.A.S."
ANTES = "2026-04-01T00:00:00+00:00"
AHORA = "2026-05-01T00:00:00+00:00"


def alerta(
    clase: str = "hallazgo_nuevo",
    urgencia: str = "mensual",
    objetivo: str = "a.com",
) -> Alerta:
    return Alerta(
        clase=clase,
        urgencia=urgencia,
        objetivo=objetivo,
        titulo=f"titulo de {clase}",
        detalle=f"detalle de {clase} en {objetivo}",
        evidencia=f"{objetivo}-openssl-{clase[:6]}",
    )


def decision(*alertas: Alerta, descartes: int = 0) -> Decision:
    return Decision(
        cliente=CLIENTE,
        momento_anterior=ANTES,
        momento_actual=AHORA,
        alertas=tuple(alertas),
        descartes=tuple(
            Descarte(objetivo="b.com", clave=f"clave_{i}", razon="mejora, no alerta")
            for i in range(descartes)
        ),
    )


def hallazgo(clave: str, severidad: str = "medio", objetivo: str = "a.com") -> Hallazgo:
    return Hallazgo(
        clave=clave,
        objetivo=objetivo,
        titulo=f"titulo de {clave} en {objetivo}",
        severidad=severidad,
        evidencia=f"{objetivo}-openssl-{clave[:6]}",
        detalle="lo que se vio",
        recomendacion="lo que habria que hacer",
    )


def informe(*hallazgos: Hallazgo, esfuerzos: dict[str, str] | None = None) -> Informe:
    return Informe(
        cliente=CLIENTE,
        momento=AHORA,
        hallazgos=tuple(hallazgos),
        esfuerzos=dict(esfuerzos or {}),
    )


def borrador(*alertas: Alerta, descartes: int = 0, **kw) -> BorradorMensual:
    return BorradorMensual.desde_decision(decision(*alertas, descartes=descartes), **kw)


def politica_con(*clases: str) -> Politica:
    p = Politica()
    for c in clases:
        p = p.relajar(c, autorizada_por="Thomas", razon="riesgo bajo y texto fijo")
    return p


# --- La relajación: por clase, con nombre y con razón ------------------------


def test_una_politica_vacia_deja_todo_en_manos_de_una_persona():
    b = borrador(alerta())
    assert b.politica.clases_relajadas == ()
    assert b.sale_solo is False
    assert b.clases_que_requieren_persona == ("hallazgo_nuevo",)


@pytest.mark.parametrize("clase", sorted(NO_SE_RELAJAN))
def test_hay_clases_que_no_se_relajan_nunca(clase):
    with pytest.raises(ValueError, match="no se relaja"):
        Relajacion(clase=clase, autorizada_por="Thomas", razon="confio")


def test_las_clases_que_no_se_relajan_quedan_fuera_de_las_relajables():
    assert NO_SE_RELAJAN.isdisjoint(CLASES_RELAJABLES)
    assert SIN_CAMBIOS in CLASES_RELAJABLES
    assert PRIMERA_REVISION not in CLASES_RELAJABLES
    # Toda clase de alerta relajable es una clase de alerta de verdad.
    for c in CLASES_RELAJABLES:
        assert c in CLASES_DE_ALERTA or c == SIN_CAMBIOS


def test_una_clase_inventada_no_se_puede_relajar():
    with pytest.raises(ValueError, match="clase desconocida"):
        Relajacion(clase="lo_que_sea", autorizada_por="Thomas", razon="porque si")


def test_una_relajacion_sin_nombre_no_es_una_politica():
    with pytest.raises(ValueError, match="es un agujero"):
        Relajacion(clase="host_nuevo", autorizada_por="   ", razon="texto fijo")


def test_una_relajacion_sin_razon_no_se_puede_revisar_despues():
    with pytest.raises(ValueError, match="no dice por qué"):
        Relajacion(clase="host_nuevo", autorizada_por="Thomas", razon="")


def test_dos_relajaciones_de_la_misma_clase_no_se_admiten():
    r = Relajacion(clase="host_nuevo", autorizada_por="Thomas", razon="texto fijo")
    with pytest.raises(ValueError, match="no se sabría"):
        Politica(relajaciones=(r, r))


def test_relajar_no_modifica_la_politica_anterior():
    vieja = Politica()
    nueva = vieja.relajar("host_nuevo", autorizada_por="Thomas", razon="texto fijo")
    assert vieja.clases_relajadas == ()
    assert nueva.clases_relajadas == ("host_nuevo",)
    assert nueva.automatica("host_nuevo") is True
    assert nueva.automatica("hallazgo_nuevo") is False
    assert nueva.por_clase("hallazgo_nuevo") is None
    assert nueva.por_clase("host_nuevo").autorizada_por == "Thomas"


def test_una_relajacion_guarda_el_momento_en_que_se_autorizo():
    r = Relajacion(
        clase="host_nuevo", autorizada_por="Thomas", razon="texto fijo", momento=AHORA
    )
    assert r.momento == AHORA
    sola = Relajacion(clase="host_nuevo", autorizada_por="Thomas", razon="texto fijo")
    assert sola.momento.endswith("+00:00")


def test_relajar_una_clase_no_relaja_las_demas():
    """La regla del doc 04: por tipo de alerta, no en bloque."""
    b = borrador(
        alerta("host_nuevo"),
        alerta("hallazgo_nuevo"),
        politica=politica_con("host_nuevo"),
    )
    assert b.sale_solo is False
    assert b.clases_que_requieren_persona == ("hallazgo_nuevo",)
    with pytest.raises(SinAprobacion, match="hallazgo_nuevo"):
        b.para_enviar()


def test_con_todas_las_clases_relajadas_el_mensaje_sale_solo():
    b = borrador(
        alerta("host_nuevo"),
        alerta("sin_comprobar"),
        politica=politica_con("host_nuevo", "sin_comprobar"),
    )
    assert b.sale_solo is True
    assert b.listo is True
    texto = b.para_enviar()
    assert "sale sin revisión" in texto
    assert "autorizó Thomas" in texto
    assert "BORRADOR" not in texto


def test_un_retroceso_no_sale_solo_ni_con_la_politica_mas_relajada():
    """La única alerta que afirma que al cliente le fue peor la mira alguien."""
    p = politica_con(*[c for c in CLASES_RELAJABLES if c != SIN_CAMBIOS])
    b = borrador(alerta("retroceso_poscuantico", "inmediata"), politica=p)
    assert b.sale_solo is False
    assert "retroceso_poscuantico" in b.clases_que_requieren_persona


# --- La aprobación -----------------------------------------------------------


def test_un_mensaje_sin_aprobar_no_se_envia():
    b = borrador(alerta())
    assert b.aprobado is False
    with pytest.raises(SinAprobacion, match="no está aprobado"):
        b.para_enviar()


def test_aprobar_devuelve_una_copia_y_no_toca_el_original():
    b = borrador(alerta())
    aprobado = b.aprobar("Thomas Osorio", momento=AHORA)
    assert b.aprobado is False
    assert aprobado.aprobado is True
    assert aprobado.aprobado_por == "Thomas Osorio"
    assert aprobado.momento_de_aprobacion == AHORA
    assert "Revisado y aprobado por Thomas Osorio" in aprobado.para_enviar()


def test_aprobar_sin_nombre_no_aprueba_nada():
    with pytest.raises(ValueError, match="nombre de quien aprueba"):
        borrador(alerta()).aprobar("  ")


def test_aprobar_le_pone_fecha_sola_si_no_se_la_dan():
    b = borrador(alerta()).aprobar("Thomas")
    assert b.momento_de_aprobacion.endswith("+00:00")


def test_un_mensaje_aprobado_no_arrastra_un_informe_sin_aprobar():
    b = BorradorMensual(
        cliente=CLIENTE,
        momento=AHORA,
        decision=decision(alerta()),
        informe=informe(hallazgo("tls_sin_1_3")),
    ).aprobar("Thomas")
    assert b.aprobado is True
    assert b.informe_pendiente is True
    assert b.listo is False
    with pytest.raises(SinAprobacion, match="de contrabando"):
        b.para_enviar()


def test_con_el_informe_aprobado_el_mensaje_aprobado_sale():
    b = BorradorMensual(
        cliente=CLIENTE,
        momento=AHORA,
        decision=decision(alerta()),
        informe=informe(hallazgo("tls_sin_1_3")).aprobar("Thomas"),
    ).aprobar("Thomas")
    assert b.informe_pendiente is False
    assert b.listo is True
    assert "Lo que hay que hacer" in b.para_enviar()


def test_guardar_un_mensaje_sin_aprobar_no_escribe_nada(tmp_path):
    destino = tmp_path / "fuera" / "mensaje.md"
    with pytest.raises(SinAprobacion):
        borrador(alerta()).guardar(destino)
    assert not destino.exists()


def test_guardar_un_mensaje_aprobado_escribe_el_mensaje(tmp_path):
    destino = tmp_path / "fuera" / "mensaje.md"
    escrito = borrador(alerta()).aprobar("Thomas").guardar(destino)
    assert escrito == destino
    assert destino.read_text(encoding="utf-8").startswith("# Vigilancia poscuántica")


def test_el_borrador_siempre_se_puede_leer_aunque_no_este_aprobado():
    texto = borrador(alerta()).markdown()
    assert "BORRADOR — SIN APROBAR" in texto
    assert "detalle de hallazgo_nuevo en a.com" in texto


# --- Lo que destapó el humo contra la red real -------------------------------


def test_si_faltan_las_dos_aprobaciones_el_error_nombra_las_dos():
    """Quejarse de una sola hacía que al arreglarla apareciera la otra."""
    b = BorradorMensual(
        cliente=CLIENTE,
        momento=AHORA,
        decision=decision(alerta()),
        informe=informe(hallazgo("tls_sin_1_3")),
    )
    with pytest.raises(SinAprobacion) as e:
        b.para_enviar()
    mensaje = str(e.value)
    assert "no está aprobado" in mensaje
    assert "de contrabando" in mensaje
    assert "hallazgo_nuevo" in mensaje


def test_un_mensaje_aprobado_no_dice_que_algo_espera_revision():
    """La revisión ya ocurrió: decir que espera a alguien sería falso."""
    b = borrador(alerta())
    assert "Esperan revisión de una persona" in b.markdown()
    assert "Esperan revisión de una persona" not in b.aprobar("Thomas").markdown()
    assert b.aprobar("Thomas").clases_que_requieren_persona == ("hallazgo_nuevo",)


def test_el_conteo_de_no_avisados_no_los_llama_a_todos_ruido():
    """Un hallazgo de un host nuevo no es ruido ni buena noticia: va al informe."""
    texto = borrador(alerta(), descartes=3).markdown()
    assert "No avisados: 3" in texto
    assert "van al informe y no a una alerta" in texto


# --- Un borrador no mezcla clientes ------------------------------------------


def test_una_decision_de_otro_cliente_no_entra_al_borrador():
    with pytest.raises(ValueError, match="no mezcla clientes"):
        BorradorMensual(cliente="Otra Empresa", momento=AHORA, decision=decision(alerta()))


def test_un_informe_de_otro_cliente_no_entra_al_borrador():
    ajeno = Informe(cliente="Otra Empresa", momento=AHORA, hallazgos=())
    with pytest.raises(ValueError, match="no mezcla clientes"):
        BorradorMensual(cliente=CLIENTE, momento=AHORA, informe=ajeno)


def test_desde_decision_toma_el_cliente_y_la_fecha_de_la_decision():
    b = BorradorMensual.desde_decision(decision(alerta()))
    assert b.cliente == CLIENTE
    assert b.momento == AHORA
    assert b.politica.clases_relajadas == ()
    assert b.redactado_con == __version__


def test_desde_decision_admite_otra_fecha_de_redaccion():
    b = BorradorMensual.desde_decision(decision(), momento="2026-05-02T00:00:00+00:00")
    assert b.momento == "2026-05-02T00:00:00+00:00"


# --- Los dos casos que no son alertas ----------------------------------------


def test_un_mes_sin_cambios_es_una_situacion_propia_y_relajable():
    b = borrador()
    assert b.clases_presentes == (SIN_CAMBIOS,)
    assert b.sale_solo is False
    relajado = borrador(politica=politica_con(SIN_CAMBIOS))
    assert relajado.sale_solo is True
    assert "Ningún cambio de esta revisión merece aviso" in relajado.para_enviar()


def test_la_primera_revision_no_habla_de_cambios_ni_sale_sola():
    b = BorradorMensual(cliente=CLIENTE, momento=AHORA)
    assert b.clases_presentes == (PRIMERA_REVISION,)
    assert b.alertas == ()
    assert b.sale_solo is False
    texto = b.markdown()
    assert "línea de base" in texto
    assert "Cambios desde la revisión" not in texto
    with pytest.raises(SinAprobacion, match="primera_revision"):
        b.para_enviar()


# --- El asunto ---------------------------------------------------------------


def test_el_asunto_dice_lo_que_hay_sin_exagerarlo():
    assert "primera revisión" in BorradorMensual(cliente=CLIENTE, momento=AHORA).asunto()
    assert "sin cambios que avisar" in borrador().asunto()
    uno = borrador(alerta()).asunto()
    assert "1 cambio en esta revisión" in uno
    dos = borrador(alerta(objetivo="a.com"), alerta(objetivo="b.com")).asunto()
    assert "2 cambios en esta revisión" in dos


def test_el_asunto_de_lo_inmediato_se_marca_y_no_cuenta_lo_mensual():
    b = borrador(
        alerta("hallazgo_nuevo", "inmediata"),
        alerta("sin_comprobar", "mensual"),
    )
    asunto = b.asunto()
    assert asunto.startswith("[Atención]")
    assert "1 aviso que no espera al mes" in asunto
    varias = borrador(
        alerta("hallazgo_nuevo", "inmediata", "a.com"),
        alerta("hallazgo_nuevo", "inmediata", "b.com"),
    ).asunto()
    assert "2 avisos" in varias


# --- Lo que el mensaje dice de sí mismo --------------------------------------


def test_el_mensaje_dice_cuantos_cambios_se_descartaron():
    texto = borrador(alerta(), descartes=7).markdown()
    assert "No avisados: 7" in texto
    assert "Cambios vistos: 8" in texto
    assert "Avisados: 1" in texto


def test_el_mensaje_dice_con_que_version_se_redacto():
    assert f"pqd {__version__}" in borrador(alerta()).markdown()


def test_el_cierre_nombra_la_autorizacion_de_cada_clase_automatica():
    texto = borrador(
        alerta("host_nuevo"), politica=politica_con("host_nuevo")
    ).markdown()
    assert "`host_nuevo` — autorizó Thomas" in texto
    assert "riesgo bajo y texto fijo" in texto


def test_el_cierre_nombra_lo_que_espera_a_una_persona():
    texto = borrador(alerta("hallazgo_nuevo")).markdown()
    assert "Esperan revisión de una persona:" in texto
    assert "`hallazgo_nuevo`" in texto


def test_el_mensaje_no_afirma_que_la_empresa_este_segura():
    prohibido = re.compile(
        r"est[aá] segur|es segur|certificamos|sin riesgo|no hay riesgo", re.I
    )
    for b in (
        borrador(alerta()),
        borrador(),
        BorradorMensual(cliente=CLIENTE, momento=AHORA),
        BorradorMensual(
            cliente=CLIENTE,
            momento=AHORA,
            decision=decision(alerta()),
            informe=informe(hallazgo("tls_sin_1_3")),
        ),
    ):
        texto = b.markdown()
        assert not prohibido.search(texto), texto
        assert "no constituye una certificación" in texto


# --- El resumen de acciones ---------------------------------------------------


def test_el_resumen_de_acciones_agrupa_por_prioridad_y_cuenta_los_hosts():
    inf = informe(
        hallazgo("cert_vencido", "critico", "a.com"),
        hallazgo("tls_sin_1_3", "medio", "a.com"),
        hallazgo("tls_sin_1_3", "medio", "b.com"),
    )
    texto = BorradorMensual(
        cliente=CLIENTE, momento=AHORA, decision=decision(alerta()), informe=inf
    ).markdown()
    assert "**P1 — Esta semana.**" in texto
    assert "(a.com)" in texto
    assert "(2 hosts)" in texto
    assert "va en el informe de" in texto


def test_el_resumen_avisa_cuando_faltan_esfuerzos_declarados():
    inf = informe(hallazgo("tls_sin_1_3"))
    texto = BorradorMensual(
        cliente=CLIENTE, momento=AHORA, decision=decision(), informe=inf
    ).markdown()
    assert "Faltan esfuerzos declarados" in texto
    declarado = informe(hallazgo("tls_sin_1_3"), esfuerzos={"tls_sin_1_3": "bajo"})
    texto = BorradorMensual(
        cliente=CLIENTE, momento=AHORA, decision=decision(), informe=declarado
    ).markdown()
    assert "Faltan esfuerzos declarados" not in texto


def test_un_informe_sin_acciones_no_dice_que_la_empresa_este_protegida():
    inf = informe(hallazgo("cert_vigente", "informativo"))
    texto = BorradorMensual(
        cliente=CLIENTE, momento=AHORA, decision=decision(), informe=inf
    ).markdown()
    assert "No quedan acciones pendientes" in texto
    assert "no dice que la empresa esté protegida" in texto


def test_sin_informe_el_mensaje_no_inventa_una_seccion_de_acciones():
    assert "Lo que hay que hacer" not in borrador(alerta()).markdown()


# --- La bitácora ---------------------------------------------------------------


def test_el_borrador_queda_en_la_bitacora_lo_manden_o_no(tmp_path):
    bitacora = Auditoria(tmp_path / "auditoria.jsonl")
    b = borrador(alerta("host_nuevo"), descartes=3, politica=politica_con("host_nuevo"))
    entrada = b.registrar_en(bitacora)
    assert entrada["accion"] == "borrador_mensual"
    assert entrada["cliente"] == CLIENTE
    assert entrada["alertas"] == 1
    assert entrada["descartes"] == 3
    assert entrada["clases"] == ["host_nuevo"]
    assert entrada["requieren_persona"] == []
    assert entrada["sale_solo"] is True
    assert entrada["aprobado_por"] is None
    assert entrada["lleva_informe"] is False
    assert entrada["redactado_con"] == __version__
    assert len(bitacora.leer()) == 1


def test_la_bitacora_de_la_primera_revision_no_cuenta_descartes(tmp_path):
    bitacora = Auditoria(tmp_path / "auditoria.jsonl")
    entrada = BorradorMensual(cliente=CLIENTE, momento=AHORA).registrar_en(bitacora)
    assert entrada["descartes"] == 0
    assert entrada["clases"] == [PRIMERA_REVISION]


# --- Las clases, en orden de lectura -------------------------------------------


def test_las_clases_presentes_salen_en_orden_de_lectura():
    b = borrador(
        alerta("sin_comprobar"),
        alerta("comparacion_no_limpia"),
        alerta("hallazgo_nuevo"),
    )
    orden = [CLASES_DE_ALERTA.index(c) for c in b.clases_presentes]
    assert orden == sorted(orden)
    assert b.clases_presentes[0] == "comparacion_no_limpia"


def test_la_misma_clase_en_varios_hosts_se_cuenta_una_vez():
    b = borrador(
        alerta("hallazgo_nuevo", objetivo="a.com"),
        alerta("hallazgo_nuevo", objetivo="b.com"),
    )
    assert b.clases_presentes == ("hallazgo_nuevo",)
    assert len(b.alertas) == 2


def test_el_modulo_no_tiene_forma_de_poner_todo_en_automatico():
    """La relajación es por clase: no hay un interruptor general."""
    texto = (mod.__file__ and open(mod.__file__, encoding="utf-8").read()) or ""
    for sospechoso in ("relajar_todo", "todo_automatico", "aprobar_todo"):
        assert sospechoso not in texto
    assert not hasattr(Politica, "relajar_todo")
