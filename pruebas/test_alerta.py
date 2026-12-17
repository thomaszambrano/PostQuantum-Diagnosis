"""Pruebas de la decisión de alerta (issue #18).

Lo que cuidan, en orden: que nada se descarte en silencio, que no se avise
nada sin evidencia, y que la falta de dato no se convierta ni en una mejora ni
en un empeoramiento.
"""

from __future__ import annotations

import pytest

from pqd import alerta as mod
from pqd.alerta import (
    CLASES_DE_ALERTA,
    URGENCIAS,
    Alerta,
    Decision,
    decidir,
)
from pqd.estado import Estado, EstadoHost, HallazgoRegistrado
from pqd.estado import comparar as comparar_estados
from pqd.indicador import Indicador, NivelHost
from pqd.indicador import comparar as comparar_indicador

VERSION = "0.1.0"


def hr(clave: str, severidad: str = "medio", objetivo: str = "a.com") -> HallazgoRegistrado:
    return HallazgoRegistrado(
        clave=clave,
        severidad=severidad,
        titulo=f"titulo de {clave}",
        evidencia=f"{objetivo}-openssl-{clave[:6]}",
    )


def host(
    objetivo: str = "a.com",
    *,
    legible: bool = True,
    hallazgos: tuple[HallazgoRegistrado, ...] = (),
) -> EstadoHost:
    return EstadoHost(
        objetivo=objetivo,
        legible=legible,
        evidencia=f"{objetivo}-openssl-saludo",
        hallazgos=hallazgos,
    )


def estado(*hosts: EstadoHost, momento: str = "2026-05-01T00:00:00+00:00", version: str = VERSION) -> Estado:
    return Estado(
        cliente="Cliente",
        momento=momento,
        version=version,
        hosts=tuple(hosts),
    )


def decidir_entre(antes: Estado, ahora: Estado) -> Decision:
    return decidir(comparar_estados(antes, ahora))


# --- La alerta en sí ---------------------------------------------------------


def test_una_alerta_sin_evidencia_no_se_construye():
    with pytest.raises(ValueError, match="sin evidencia no se avisa"):
        Alerta(
            clase="hallazgo_nuevo",
            urgencia="mensual",
            objetivo="a.com",
            titulo="algo",
            detalle="algo pasó",
            evidencia="",
        )


def test_rechaza_clases_y_urgencias_inventadas():
    with pytest.raises(ValueError, match="clase de alerta desconocida"):
        Alerta(
            clase="pánico",
            urgencia="mensual",
            objetivo="a.com",
            titulo="t",
            detalle="d",
            evidencia="e",
        )
    with pytest.raises(ValueError, match="urgencia desconocida"):
        Alerta(
            clase="hallazgo_nuevo",
            urgencia="ya mismo",
            objetivo="a.com",
            titulo="t",
            detalle="d",
            evidencia="e",
        )


# --- Lo que se avisa ---------------------------------------------------------


def test_un_hallazgo_nuevo_grave_interrumpe_el_mes():
    antes = estado(host())
    ahora = estado(host(hallazgos=(hr("cert_vencido", "critico"),)))
    d = decidir_entre(antes, ahora)
    assert [(a.clase, a.urgencia) for a in d.alertas] == [
        ("hallazgo_nuevo", "inmediata")
    ]
    assert d.merece_aviso_inmediato is True


def test_un_hallazgo_nuevo_medio_espera_al_informe_del_mes():
    antes = estado(host())
    ahora = estado(host(hallazgos=(hr("spf_ausente", "medio"),)))
    d = decidir_entre(antes, ahora)
    assert [(a.clase, a.urgencia) for a in d.alertas] == [
        ("hallazgo_nuevo", "mensual")
    ]
    assert d.merece_aviso_inmediato is False


def test_un_hallazgo_nuevo_informativo_no_es_una_alerta():
    antes = estado(host())
    ahora = estado(host(hallazgos=(hr("cert_vigente", "informativo"),)))
    d = decidir_entre(antes, ahora)
    assert d.alertas == ()
    assert [x.razon for x in d.descartes] == [
        "apareció con severidad informativo: va al informe del mes, no a un aviso"
    ]


def test_una_severidad_que_sube_avisa_y_una_que_baja_no():
    antes = estado(
        host("a.com", hallazgos=(hr("cert_vence_pronto", "medio", "a.com"),)),
        host("b.com", hallazgos=(hr("cert_vence_pronto", "alto", "b.com"),)),
    )
    ahora = estado(
        host("a.com", hallazgos=(hr("cert_vence_pronto", "alto", "a.com"),)),
        host("b.com", hallazgos=(hr("cert_vence_pronto", "medio", "b.com"),)),
    )
    d = decidir_entre(antes, ahora)
    assert [(a.objetivo, a.clase) for a in d.alertas] == [
        ("a.com", "severidad_al_alza")
    ]
    assert [(x.objetivo, x.razon) for x in d.descartes] == [
        ("b.com", "bajó de alto a medio: mejora, no alerta")
    ]


def test_un_critico_que_persiste_se_sigue_avisando():
    h = (hr("cert_vencido", "critico"),)
    d = decidir_entre(estado(host(hallazgos=h)), estado(host(hallazgos=h)))
    assert [(a.clase, a.urgencia) for a in d.alertas] == [
        ("persiste_critico", "mensual")
    ]


def test_lo_que_persiste_sin_ser_critico_no_vuelve_a_avisar():
    h = (hr("spf_ausente", "medio"),)
    d = decidir_entre(estado(host(hallazgos=h)), estado(host(hallazgos=h)))
    assert d.alertas == ()
    assert "ya está en el informe" in d.descartes[0].razon


def test_lo_resuelto_no_es_una_alerta_pero_queda_registrado():
    antes = estado(host(hallazgos=(hr("cert_vencido", "critico"),)))
    ahora = estado(host())
    d = decidir_entre(antes, ahora)
    assert d.alertas == ()
    assert d.descartes[0].razon == (
        "ya no aparece y el host respondió: buena noticia"
    )


# --- La falta de dato --------------------------------------------------------


def test_no_poder_comprobar_un_hallazgo_no_lo_da_por_resuelto():
    antes = estado(host(hallazgos=(hr("cert_vencido", "critico"),)))
    ahora = estado(host(legible=False))
    d = decidir_entre(antes, ahora)
    assert [a.clase for a in d.alertas] == ["sin_comprobar"]
    a = d.alertas[0]
    assert "No se pudo comprobar" in a.titulo
    assert "no se afirma que esté resuelto" in a.detalle.lower()
    # La evidencia que queda es la del mes que sí lo vio.
    assert a.evidencia == "a.com-openssl-cert_v"


def test_la_primera_lectura_de_un_host_no_es_un_cambio():
    antes = estado(host(legible=False))
    ahora = estado(host(hallazgos=(hr("cert_vencido", "critico"),)))
    d = decidir_entre(antes, ahora)
    assert d.alertas == ()
    assert "primera revisión que pudo leer este host" in d.descartes[0].razon


# --- Hosts -------------------------------------------------------------------


def test_un_host_nuevo_avisa_y_sus_hallazgos_graves_tambien():
    antes = estado()
    ahora = estado(
        host(
            "nuevo.com",
            hallazgos=(
                hr("cert_vencido", "critico", "nuevo.com"),
                hr("spf_ausente", "medio", "nuevo.com"),
            ),
        )
    )
    d = decidir_entre(antes, ahora)
    clases = [a.clase for a in d.alertas]
    assert "host_nuevo" in clases
    assert "hallazgo_en_host_nuevo" in clases
    grave = next(a for a in d.alertas if a.clase == "hallazgo_en_host_nuevo")
    # No se afirma que el hallazgo sea nuevo: no hay con qué compararlo.
    assert "no hay revisión anterior" in grave.detalle
    assert grave.urgencia == "inmediata"
    # El de severidad media queda registrado, no avisado.
    assert any("host nuevo, hallazgo de severidad medio" in x.razon for x in d.descartes)


def test_un_host_nuevo_no_dice_desde_cuando_esta_expuesto():
    d = decidir_entre(estado(), estado(host("nuevo.com")))
    a = next(x for x in d.alertas if x.clase == "host_nuevo")
    assert "No se sabe desde cuándo está expuesto" in a.detalle


def test_un_host_que_sale_de_la_revision_avisa_con_la_evidencia_que_hay():
    antes = estado(host("viejo.com"))
    d = decidir_entre(antes, estado())
    a = next(x for x in d.alertas if x.clase == "host_retirado")
    assert a.evidencia == "viejo.com-openssl-saludo"
    assert "salido del alcance" in a.detalle


# --- Versión del producto ----------------------------------------------------


def test_si_el_producto_cambio_la_comparacion_se_avisa_como_no_limpia():
    antes = estado(host(), version="0.1.0")
    ahora = estado(host(), version="0.2.0")
    d = decidir_entre(antes, ahora)
    assert [a.clase for a in d.alertas] == ["comparacion_no_limpia"]
    assert "0.1.0" in d.alertas[0].evidencia
    assert "0.2.0" in d.alertas[0].evidencia


def test_la_comparacion_no_limpia_encabeza_el_mensaje():
    # No compite por urgencia con las alertas de hosts: dice como hay que leer
    # todas las demas, asi que va antes que cualquier seccion.
    antes = estado(host(), version="0.1.0")
    ahora = estado(
        host(hallazgos=(hr("cert_vencido", "critico"),)), version="0.2.0"
    )
    d = decidir_entre(antes, ahora)
    assert len(d.comparacion_no_limpia) == 1
    assert [a.clase for a in d.sobre_hosts] == ["hallazgo_nuevo"]
    texto = d.markdown()
    assert texto.index("**Atención.**") < texto.index("Requieren atención ahora")


def test_si_solo_cambio_la_version_el_mensaje_lo_dice_y_no_inventa_alertas():
    d = decidir_entre(
        estado(host(), version="0.1.0"), estado(host(), version="0.2.0")
    )
    texto = d.markdown()
    assert "**Atención.**" in texto
    assert "Ningún cambio de esta revisión merece aviso" in texto
    assert "###" not in texto


# --- Indicador poscuántico ---------------------------------------------------


def nivel(objetivo: str, n: str) -> NivelHost:
    return NivelHost(
        objetivo=objetivo,
        nivel=n,
        evidencia=f"{objetivo}-openssl-nivel",
        protocolo="TLSv1.3",
        grupo="X25519MLKEM768" if n == "hibrido" else "x25519",
    )


def test_un_host_que_vuelve_a_intercambio_clasico_avisa_de_inmediato():
    antes = Indicador(
        cliente="Cliente",
        momento="2026-05-01T00:00:00+00:00",
        hosts=(nivel("a.com", "hibrido"),),
    )
    ahora = Indicador(
        cliente="Cliente",
        momento="2026-06-01T00:00:00+00:00",
        hosts=(nivel("a.com", "clasico"),),
    )
    d = decidir(
        comparar_estados(estado(host()), estado(host())),
        comparar_indicador(antes, ahora),
    )
    a = next(x for x in d.alertas if x.clase == "retroceso_poscuantico")
    assert a.urgencia == "inmediata"
    assert "Intercambio híbrido" in a.detalle
    assert "Intercambio clásico" in a.detalle
    assert a.evidencia == "a.com-openssl-nivel"


def test_una_mejora_del_indicador_no_es_una_alerta():
    antes = Indicador(
        cliente="Cliente",
        momento="2026-05-01T00:00:00+00:00",
        hosts=(nivel("a.com", "clasico"),),
    )
    ahora = Indicador(
        cliente="Cliente",
        momento="2026-06-01T00:00:00+00:00",
        hosts=(nivel("a.com", "hibrido"),),
    )
    d = decidir(
        comparar_estados(estado(host()), estado(host())),
        comparar_indicador(antes, ahora),
    )
    assert d.alertas == ()
    assert any("mejora" in x.clave for x in d.descartes)


def test_sin_comparacion_de_indicador_la_decision_funciona_igual():
    d = decidir(comparar_estados(estado(host()), estado(host())))
    assert d.alertas == ()
    assert d.descartes == ()


# --- Nada se descarta en silencio --------------------------------------------

def test_todo_cambio_termina_en_una_alerta_o_en_un_descarte():
    antes = estado(
        host("a.com", hallazgos=(hr("cert_vencido", "critico", "a.com"),)),
        host("b.com", hallazgos=(hr("spf_ausente", "medio", "b.com"),)),
        host("c.com", hallazgos=(hr("cert_vigente", "informativo", "c.com"),)),
        host("sale.com"),
    )
    ahora = estado(
        host("a.com", hallazgos=(hr("cert_vencido", "critico", "a.com"),)),
        host("b.com"),
        host("c.com", hallazgos=(hr("cert_vigente", "informativo", "c.com"),)),
        host("entra.com", hallazgos=(hr("tls_sin_1_3", "medio", "entra.com"),)),
    )
    comparacion = comparar_estados(antes, ahora)
    d = decidir(comparacion)
    # Cada cambio de hallazgo produjo exactamente una cosa.
    vistos = len(d.alertas) + len(d.descartes)
    esperados = (
        len(comparacion.cambios)
        + len(comparacion.cambios_de_host)
        + 1  # el hallazgo del host nuevo
    )
    assert vistos == esperados


def test_el_resumen_dice_cuantos_cambios_se_descartaron():
    antes = estado(host(hallazgos=(hr("cert_vigente", "informativo"),)))
    ahora = estado(host(hallazgos=(hr("cert_vencido", "critico"),)))
    r = decidir_entre(antes, ahora).resumen()
    assert r["merece_aviso"] is True
    assert r["merece_aviso_inmediato"] is True
    assert r["descartados"] == 1
    assert r["cliente"] == "Cliente"


# --- El mensaje ---------------------------------------------------------------


def test_el_mensaje_sin_alertas_dice_cuantos_cambios_se_revisaron():
    antes = estado(host(hallazgos=(hr("cert_vigente", "informativo"),)))
    ahora = estado(host(hallazgos=(hr("cert_vigente", "informativo"),)))
    texto = decidir_entre(antes, ahora).markdown()
    assert "Ningún cambio de esta revisión merece aviso" in texto
    assert "descartaron 1 cambios" in texto


def test_el_mensaje_separa_lo_inmediato_de_lo_del_mes():
    antes = estado(host("a.com"), host("b.com"))
    ahora = estado(
        host("a.com", hallazgos=(hr("cert_vencido", "critico", "a.com"),)),
        host("b.com", hallazgos=(hr("spf_ausente", "medio", "b.com"),)),
    )
    texto = decidir_entre(antes, ahora).markdown()
    assert "### Requieren atención ahora" in texto
    assert "### Para la revisión del mes" in texto
    assert texto.index("Requieren atención ahora") < texto.index("Para la revisión del mes")


def test_el_mensaje_enlaza_la_evidencia_de_cada_alerta():
    antes = estado(host())
    ahora = estado(host(hallazgos=(hr("cert_vencido", "critico"),)))
    d = decidir_entre(antes, ahora)
    texto = d.markdown()
    for a in d.alertas:
        assert f"`{a.evidencia}`" in texto


def test_el_mensaje_dice_cuantos_cambios_no_se_avisaron():
    antes = estado(host(hallazgos=(hr("cert_vigente", "informativo"),)))
    ahora = estado(
        host(
            hallazgos=(
                hr("cert_vigente", "informativo"),
                hr("cert_vencido", "critico"),
            )
        )
    )
    texto = decidir_entre(antes, ahora).markdown()
    assert "no se avisaron por ser ruido, buenas noticias o puntos" in texto


# --- Coherencia de las tablas --------------------------------------------------


def test_las_urgencias_van_de_mas_a_menos():
    assert URGENCIAS == ("inmediata", "mensual")


def test_los_umbrales_son_los_que_dice_la_documentacion():
    from pqd.evidencia import SEVERIDADES

    assert SEVERIDADES[mod.UMBRAL_INMEDIATO] == "alto"
    assert SEVERIDADES[mod.UMBRAL_DE_AVISO] == "medio"


def test_toda_clase_de_alerta_se_puede_producir():
    # Si se agrega una clase y nada la produce, es texto muerto en una tabla
    # que las pruebas dan por buena.
    producidas = set()

    antes = estado(
        host("a.com", hallazgos=(hr("cert_vencido", "critico", "a.com"),)),
        host("b.com", hallazgos=(hr("cert_vence_pronto", "medio", "b.com"),)),
        host("c.com", hallazgos=(hr("cert_vencido", "critico", "c.com"),)),
        host("sale.com"),
        version="0.1.0",
    )
    ahora = estado(
        host(
            "a.com",
            hallazgos=(
                hr("cert_vencido", "critico", "a.com"),
                hr("cert_autofirmado", "alto", "a.com"),
            ),
        ),
        host("b.com", hallazgos=(hr("cert_vence_pronto", "alto", "b.com"),)),
        host("c.com", legible=False),
        host("entra.com", hallazgos=(hr("cert_vencido", "critico", "entra.com"),)),
        host("d.com", hallazgos=(hr("spf_permite_a_cualquiera", "alto", "d.com"),)),
        version="0.2.0",
    )
    ind_antes = Indicador(
        cliente="Cliente",
        momento="2026-05-01T00:00:00+00:00",
        hosts=(nivel("a.com", "hibrido"),),
    )
    ind_ahora = Indicador(
        cliente="Cliente",
        momento="2026-06-01T00:00:00+00:00",
        hosts=(nivel("a.com", "clasico"),),
    )
    d = decidir(
        comparar_estados(antes, ahora), comparar_indicador(ind_antes, ind_ahora)
    )
    producidas |= {a.clase for a in d.alertas}
    assert producidas == set(CLASES_DE_ALERTA), sorted(
        set(CLASES_DE_ALERTA) - producidas
    )
