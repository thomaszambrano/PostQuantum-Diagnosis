"""Pruebas de la plantilla de informe (issue #15).

Lo que estas pruebas cuidan, en orden de importancia:

1. Que ningún hallazgo del producto pueda llegar al informe sin tener escrito
   por qué le importa al negocio. Es una prueba que recorre el paquete, no una
   lista a mano: si mañana un escáner agrega una clave, esta prueba falla
   hasta que alguien escriba el texto.
2. Que un informe sin aprobar no produzca entregable.
3. Que el informe no afirme lo que no midió: ni que algo está seguro, ni un
   esfuerzo que nadie declaró, ni una prioridad para un hallazgo informativo.
"""

from __future__ import annotations

import pathlib
import re

import pytest

from pqd import informe as mod
from pqd.evidencia import SEVERIDADES, Hallazgo
from pqd.informe import (
    CLAVES_DE_COBERTURA,
    CLAVES_DE_CONFIRMACION,
    ESFUERZOS,
    PLAZOS,
    POR_QUE_IMPORTA,
    PRIORIDADES,
    TITULOS,
    GrupoDeAccion,
    HallazgoPriorizado,
    Informe,
    SinAprobacion,
    prioridad_de,
)

RAIZ = pathlib.Path(__file__).resolve().parent.parent / "pqd"

_CLAVE = re.compile(r'(?:^|[^_a-z])clave="([a-z0-9_]+)"')
_CLAVE_ARMADA = re.compile(r'severidad,\s*clave\s*=\s*"[a-z]+",\s*"([a-z0-9_]+)"')


def claves_del_paquete() -> set[str]:
    """Las claves de hallazgo que el código puede producir hoy.

    Se leen del código y no de una lista escrita a mano, que es lo que vuelve
    útil a la prueba: una clave nueva aparece acá sola.
    """
    claves: set[str] = set()
    for archivo in sorted(RAIZ.rglob("*.py")):
        if archivo.name == "informe.py":
            continue
        texto = archivo.read_text(encoding="utf-8")
        claves |= set(_CLAVE.findall(texto))
        claves |= set(_CLAVE_ARMADA.findall(texto))
    return claves


def hallazgo(clave: str, severidad: str = "medio", objetivo: str = "a.com") -> Hallazgo:
    return Hallazgo(
        clave=clave,
        objetivo=objetivo,
        titulo=f"titulo de {clave}",
        severidad=severidad,
        evidencia=f"{objetivo}-openssl-abc123",
        detalle=f"detalle de {clave}",
        recomendacion=f"arreglo de {clave}",
    )


# --- La prueba que sostiene la plantilla -------------------------------------


def test_la_lectura_de_claves_encuentra_algo():
    # Si el regex deja de encontrar claves, la prueba de abajo pasaría vacía y
    # no cuidaría nada. Esta la respalda.
    claves = claves_del_paquete()
    assert len(claves) >= 40
    assert "pqc_intercambio_clasico" in claves
    assert "cert_vence_muy_pronto" in claves  # se arma en dos pasos


def test_todo_hallazgo_del_producto_tiene_escrito_por_que_importa():
    faltan = sorted(claves_del_paquete() - set(POR_QUE_IMPORTA))
    assert faltan == [], (
        "estas claves saldrían en el informe sin explicar por qué le importan "
        f"al cliente: {faltan}"
    )


def test_todo_hallazgo_del_producto_tiene_titulo_de_clase():
    faltan = sorted(claves_del_paquete() - set(TITULOS))
    assert faltan == [], (
        "estas claves no sabrían cómo encabezarse en el informe: "
        f"{faltan}"
    )


def test_el_informe_rechaza_una_clave_sin_titulo_de_clase(monkeypatch):
    # El texto existe pero el título no: tiene que fallar igual.
    monkeypatch.setitem(mod.POR_QUE_IMPORTA, "clave_sin_titulo", "importa porque sí")
    with pytest.raises(ValueError, match="título de clase"):
        Informe.desde_hallazgos(
            "Cliente",
            [hallazgo("clave_sin_titulo", "alto")],
            momento="2026-06-01T00:00:00+00:00",
        )


def test_no_sobra_texto_de_claves_que_ya_no_existen():
    # Un texto huérfano no rompe el informe, pero sí engaña a quien lo lea
    # creyendo que el producto todavía detecta eso.
    sobran = sorted(set(POR_QUE_IMPORTA) - claves_del_paquete())
    assert sobran == []


def test_cobertura_y_confirmacion_nombran_claves_reales_y_no_se_solapan():
    claves = claves_del_paquete()
    assert CLAVES_DE_COBERTURA <= claves
    assert CLAVES_DE_CONFIRMACION <= claves
    assert not (CLAVES_DE_COBERTURA & CLAVES_DE_CONFIRMACION)


def test_ningun_texto_de_por_que_importa_afirma_que_algo_esta_seguro():
    # "certificado" es una palabra legitima del dominio: lo que no puede
    # aparecer es la promesa.
    prohibido = re.compile(
        r"est[áa]n? (segur|protegid)|es segur|garantiza|certificamos|"
        r"sin riesgo|no hay riesgo",
        re.I,
    )
    culpables = [c for c, t in POR_QUE_IMPORTA.items() if prohibido.search(t)]
    assert culpables == []


# --- Prioridad ---------------------------------------------------------------


def test_la_prioridad_sale_de_la_severidad():
    assert prioridad_de("critico") == "P1"
    assert prioridad_de("alto") == "P2"
    assert prioridad_de("medio") == "P3"
    assert prioridad_de("bajo") == "P4"


def test_un_esfuerzo_bajo_sube_un_escalon_y_nunca_mas():
    assert prioridad_de("alto", "bajo") == "P1"
    assert prioridad_de("bajo", "bajo") == "P3"
    # P1 ya es el techo.
    assert prioridad_de("critico", "bajo") == "P1"


def test_un_esfuerzo_alto_no_baja_la_prioridad_de_un_critico():
    # Que algo sea caro de arreglar no lo vuelve menos urgente.
    assert prioridad_de("critico", "alto") == "P1"
    assert prioridad_de("critico", "medio") == "P1"


def test_un_esfuerzo_sin_declarar_no_mueve_nada():
    # Contra la tabla base, no contra `prioridad_de(severidad)`: el valor por
    # defecto de ese argumento es justamente `sin_declarar`, asi que
    # compararlos seria compararlo consigo mismo.
    for severidad, base in mod.PRIORIDAD_BASE.items():
        assert prioridad_de(severidad, "sin_declarar") == base


def test_un_hallazgo_informativo_no_lleva_prioridad():
    with pytest.raises(ValueError, match="no es una acción"):
        prioridad_de("informativo")


def test_rechaza_severidades_y_esfuerzos_inventados():
    with pytest.raises(ValueError, match="severidad desconocida"):
        prioridad_de("gravísimo")
    with pytest.raises(ValueError, match="esfuerzo desconocido"):
        prioridad_de("alto", "poquito")


def test_todas_las_prioridades_tienen_plazo():
    assert set(PLAZOS) == set(PRIORIDADES)


def test_el_priorizado_rechaza_un_esfuerzo_inventado():
    with pytest.raises(ValueError, match="esfuerzo desconocido"):
        HallazgoPriorizado(hallazgo=hallazgo("tls_sin_1_3"), esfuerzo="ninguno")


def test_el_priorizado_expone_plazo_y_por_que_importa():
    p = HallazgoPriorizado(hallazgo=hallazgo("tls_sin_1_3"), esfuerzo="bajo")
    assert p.prioridad == "P2"
    assert p.plazo == PLAZOS["P2"]
    assert p.por_que_importa == POR_QUE_IMPORTA["tls_sin_1_3"]


# --- Los cuatro grupos -------------------------------------------------------


def test_las_acciones_van_de_lo_mas_urgente_a_lo_menos():
    inf = Informe.desde_hallazgos(
        "Cliente",
        [
            hallazgo("spf_suave", "bajo"),
            hallazgo("cert_vencido", "critico"),
            hallazgo("pqc_intercambio_clasico", "medio"),
            hallazgo("cert_hash_roto", "alto"),
        ],
        momento="2026-06-01T00:00:00+00:00",
    )
    assert [a.prioridad for a in inf.acciones] == ["P1", "P2", "P3", "P4"]
    assert [a.hallazgo.clave for a in inf.acciones] == [
        "cert_vencido",
        "cert_hash_roto",
        "pqc_intercambio_clasico",
        "spf_suave",
    ]


def test_una_clave_de_cobertura_no_entra_a_las_acciones_aunque_tenga_severidad():
    # `pqc_indeterminado` es "bajo", pero no es una tarea del cliente: es un
    # límite de la revisión. Pedirle que lo "arregle" sería pedirle que arregle
    # nuestra falta de datos.
    inf = Informe.desde_hallazgos(
        "Cliente",
        [hallazgo("pqc_indeterminado", "bajo")],
        momento="2026-06-01T00:00:00+00:00",
    )
    assert inf.acciones == ()
    assert [h.clave for h in inf.cobertura] == ["pqc_indeterminado"]


def test_cada_informativo_cae_en_su_grupo_y_en_uno_solo():
    hs = [
        hallazgo("tls_sin_respuesta", "informativo"),
        hallazgo("cert_vigente", "informativo"),
        hallazgo("spf_delegado", "informativo"),
    ]
    inf = Informe.desde_hallazgos("Cliente", hs, momento="2026-06-01T00:00:00+00:00")
    assert [h.clave for h in inf.cobertura] == ["tls_sin_respuesta"]
    assert [h.clave for h in inf.confirmaciones] == ["cert_vigente"]
    assert [h.clave for h in inf.observaciones] == ["spf_delegado"]
    assert inf.acciones == ()


def test_el_informe_rechaza_un_hallazgo_sin_texto_de_por_que_importa():
    with pytest.raises(ValueError, match="por qué importan"):
        Informe.desde_hallazgos(
            "Cliente",
            [hallazgo("clave_inventada_de_prueba", "alto")],
            momento="2026-06-01T00:00:00+00:00",
        )


def test_el_informe_rechaza_un_esfuerzo_inventado():
    with pytest.raises(ValueError, match="esfuerzo desconocido"):
        Informe.desde_hallazgos(
            "Cliente",
            [hallazgo("tls_sin_1_3")],
            esfuerzos={"tls_sin_1_3": "medio tirando a alto"},
            momento="2026-06-01T00:00:00+00:00",
        )


def test_lo_que_el_cliente_no_declaro_queda_sin_declarar():
    inf = Informe.desde_hallazgos(
        "Cliente",
        [hallazgo("tls_sin_1_3"), hallazgo("spf_ausente")],
        esfuerzos={"tls_sin_1_3": "bajo"},
        momento="2026-06-01T00:00:00+00:00",
    )
    assert inf.sin_esfuerzo_declarado == ("spf_ausente",)
    por_clave = {a.hallazgo.clave: a.esfuerzo for a in inf.acciones}
    assert por_clave == {"tls_sin_1_3": "bajo", "spf_ausente": "sin_declarar"}


# --- Aprobación --------------------------------------------------------------


def test_un_informe_sin_aprobar_no_produce_entregable():
    inf = Informe.desde_hallazgos(
        "Cliente", [hallazgo("cert_vencido", "critico")],
        momento="2026-06-01T00:00:00+00:00",
    )
    assert inf.aprobado is False
    with pytest.raises(SinAprobacion, match="no está aprobado"):
        inf.para_enviar()


def test_el_borrador_se_puede_leer_y_dice_que_es_un_borrador():
    inf = Informe.desde_hallazgos(
        "Cliente", [hallazgo("cert_vencido", "critico")],
        momento="2026-06-01T00:00:00+00:00",
    )
    texto = inf.markdown()
    assert "BORRADOR — SIN APROBAR" in texto
    assert "no puede salir" in texto


def test_aprobar_no_modifica_el_informe_original():
    inf = Informe.desde_hallazgos(
        "Cliente", [hallazgo("cert_vencido", "critico")],
        momento="2026-06-01T00:00:00+00:00",
    )
    aprobado = inf.aprobar("Thomas", momento="2026-06-02T10:00:00+00:00")
    assert inf.aprobado is False
    assert aprobado.aprobado is True
    assert aprobado.aprobado_por == "Thomas"
    texto = aprobado.para_enviar()
    assert "BORRADOR" not in texto
    assert "aprobado por Thomas" in texto
    assert "2026-06-02T10:00:00+00:00" in texto


def test_aprobar_necesita_el_nombre_de_una_persona():
    inf = Informe.desde_hallazgos("Cliente", [], momento="2026-06-01T00:00:00+00:00")
    with pytest.raises(ValueError, match="nombre de quien aprueba"):
        inf.aprobar("   ")


def test_aprobar_sin_momento_pone_la_fecha_sola():
    inf = Informe.desde_hallazgos("Cliente", [], momento="2026-06-01T00:00:00+00:00")
    aprobado = inf.aprobar("Thomas")
    assert aprobado.momento_de_aprobacion is not None
    assert aprobado.momento_de_aprobacion.endswith("+00:00")


def test_desde_hallazgos_sin_momento_pone_la_fecha_sola():
    inf = Informe.desde_hallazgos("Cliente", [])
    assert inf.momento.endswith("+00:00")


def test_guardar_escribe_el_entregable_aprobado(tmp_path):
    inf = Informe.desde_hallazgos(
        "Cliente", [hallazgo("cert_vencido", "critico")],
        momento="2026-06-01T00:00:00+00:00",
    ).aprobar("Thomas", momento="2026-06-02T10:00:00+00:00")
    destino = inf.guardar(tmp_path / "entregables" / "cliente.md")
    assert destino.read_text(encoding="utf-8").startswith("# Diagnóstico")


def test_guardar_un_informe_sin_aprobar_no_escribe_nada(tmp_path):
    inf = Informe.desde_hallazgos(
        "Cliente", [hallazgo("cert_vencido", "critico")],
        momento="2026-06-01T00:00:00+00:00",
    )
    destino = tmp_path / "fuera" / "cliente.md"
    with pytest.raises(SinAprobacion):
        inf.guardar(destino)
    assert not destino.exists()


# --- El documento ------------------------------------------------------------


def test_el_informe_nunca_dice_que_la_empresa_esta_segura():
    # Todos los hallazgos del producto, todos a la vez, en el peor caso para
    # la redacción: el informe más largo posible.
    hs = []
    for clave in sorted(POR_QUE_IMPORTA):
        if clave in CLAVES_DE_COBERTURA or clave in CLAVES_DE_CONFIRMACION:
            severidad = "informativo"
        else:
            severidad = "alto"
        hs.append(hallazgo(clave, severidad))
    inf = Informe.desde_hallazgos(
        "Cliente", hs, momento="2026-06-01T00:00:00+00:00"
    ).aprobar("Thomas", momento="2026-06-02T10:00:00+00:00")
    texto = inf.para_enviar()
    prohibido = re.compile(
        r"est[áa] (segur|protegid)|empresa segura|certificamos|garantizamos", re.I
    )
    assert not prohibido.search(texto)
    assert "no constituye una certificación" in texto
    assert "No es una certificación" in texto


def test_el_documento_trae_las_cinco_cosas_de_cada_hallazgo():
    inf = Informe.desde_hallazgos(
        "Cliente",
        [hallazgo("pqc_intercambio_clasico", "medio")],
        esfuerzos={"pqc_intercambio_clasico": "medio"},
        momento="2026-06-01T00:00:00+00:00",
    )
    texto = inf.markdown()
    assert "**Qué pasa.**" in texto
    assert "**Por qué importa.**" in texto
    assert "**Cómo arreglarlo.**" in texto
    assert "**Esfuerzo:** medio" in texto
    assert "**Prioridad:** P3" in texto


def test_cada_hallazgo_del_documento_enlaza_su_evidencia():
    hs = [
        hallazgo("cert_vencido", "critico", "a.com"),
        hallazgo("tls_sin_respuesta", "informativo", "b.com"),
        hallazgo("cert_vigente", "informativo", "c.com"),
        hallazgo("spf_delegado", "informativo", "d.com"),
    ]
    texto = Informe.desde_hallazgos(
        "Cliente", hs, momento="2026-06-01T00:00:00+00:00"
    ).markdown()
    for h in hs:
        assert f"`{h.evidencia}`" in texto


def test_el_documento_avisa_cuando_el_esfuerzo_esta_sin_declarar():
    inf = Informe.desde_hallazgos(
        "Cliente", [hallazgo("spf_ausente")], momento="2026-06-01T00:00:00+00:00"
    )
    texto = inf.markdown()
    assert "sin declarar" in texto
    assert "no se ve desde internet" in texto


def test_un_informe_sin_acciones_no_declara_al_cliente_a_salvo():
    inf = Informe.desde_hallazgos(
        "Cliente",
        [hallazgo("cert_vigente", "informativo")],
        momento="2026-06-01T00:00:00+00:00",
    )
    texto = inf.markdown()
    assert "no significa que la empresa esté protegida" in texto


def test_las_secciones_vacias_no_salen():
    inf = Informe.desde_hallazgos(
        "Cliente",
        [hallazgo("cert_vencido", "critico")],
        momento="2026-06-01T00:00:00+00:00",
    )
    texto = inf.markdown()
    assert "## Lo que no se pudo revisar" not in texto
    assert "## Observado funcionando" not in texto
    assert "## Otras observaciones" not in texto


def test_el_indicador_entra_al_documento_cuando_se_pasa():
    inf = Informe.desde_hallazgos(
        "Cliente",
        [],
        indicador={"avance": 40.0, "hosts_totales": 5, "hosts_no_evaluables": 1},
        momento="2026-06-01T00:00:00+00:00",
    )
    texto = inf.markdown()
    assert "40.0%" in texto
    assert "**No evaluables:** 1" in texto


def test_un_indicador_sin_avance_lo_dice_en_vez_de_poner_cero():
    # Cero por ciento y "no se pudo medir" son cosas distintas.
    inf = Informe.desde_hallazgos(
        "Cliente",
        [],
        indicador={"avance": None, "hosts_totales": 2, "hosts_no_evaluables": 2},
        momento="2026-06-01T00:00:00+00:00",
    )
    texto = inf.markdown()
    assert "sin dato" in texto
    assert "0%" not in texto


def test_los_cambios_del_mes_entran_con_su_advertencia_de_version():
    inf = Informe.desde_hallazgos(
        "Cliente",
        [],
        cambios={
            "advertencia_de_version": "El producto cambió entre las dos revisiones.",
            "aparecidos": ["a.com: cert_vencido"],
            "resueltos": [],
            "sin_dato": ["b.com: spf_ausente"],
        },
        momento="2026-06-01T00:00:00+00:00",
    )
    texto = inf.markdown()
    assert "El producto cambió entre las dos revisiones." in texto
    assert "a.com: cert_vencido" in texto
    assert "No se pudieron comprobar" in texto
    assert "Ya no aparecen" not in texto


def test_el_documento_siempre_cierra_con_sus_limites():
    texto = Informe.desde_hallazgos(
        "Cliente", [], momento="2026-06-01T00:00:00+00:00"
    ).markdown()
    assert "## Alcance y límites" in texto
    assert "No entra a los sistemas del cliente" in texto
    assert texto.endswith("\n")


def test_las_tablas_de_configuracion_son_coherentes():
    assert mod.PRIORIDAD_BASE.keys() == set(SEVERIDADES) - {"informativo"}
    assert set(mod.PRIORIDAD_BASE.values()) == set(PRIORIDADES)
    assert set(mod.ETIQUETAS_DE_ESFUERZO) == set(ESFUERZOS)


# --- Agrupación por clave ----------------------------------------------------


def test_la_misma_accion_en_varios_hosts_se_dice_una_sola_vez():
    hs = [hallazgo("tls_sin_1_3", "medio", f"h{i}.com") for i in range(3)]
    inf = Informe.desde_hallazgos("Cliente", hs, momento="2026-06-01T00:00:00+00:00")
    assert len(inf.acciones) == 3
    assert len(inf.grupos_de_accion) == 1
    g = inf.grupos_de_accion[0]
    assert g.hosts == ("h0.com", "h1.com", "h2.com")
    texto = inf.markdown()
    assert texto.count("**Por qué importa.**") == 1
    assert "**Hosts afectados:** 3" in texto


def test_agrupar_no_pierde_la_evidencia_de_ningun_host():
    hs = [hallazgo("tls_sin_1_3", "medio", f"h{i}.com") for i in range(3)]
    texto = Informe.desde_hallazgos(
        "Cliente", hs, momento="2026-06-01T00:00:00+00:00"
    ).markdown()
    for h in hs:
        assert f"`{h.evidencia}`" in texto
        assert h.objetivo in texto


def test_una_clave_con_dos_severidades_son_dos_grupos():
    # Si la misma clave sale con severidades distintas, los plazos son
    # distintos: juntarlas escondería la urgente dentro de la otra.
    hs = [
        hallazgo("spf_demasiadas_consultas", "medio", "a.com"),
        hallazgo("spf_demasiadas_consultas", "alto", "b.com"),
    ]
    inf = Informe.desde_hallazgos("Cliente", hs, momento="2026-06-01T00:00:00+00:00")
    assert [(g.prioridad, g.hosts) for g in inf.grupos_de_accion] == [
        ("P2", ("b.com",)),
        ("P3", ("a.com",)),
    ]


def test_un_grupo_de_un_solo_host_se_ve_como_antes():
    inf = Informe.desde_hallazgos(
        "Cliente",
        [hallazgo("tls_sin_1_3", "medio", "solo.com")],
        momento="2026-06-01T00:00:00+00:00",
    )
    texto = inf.markdown()
    assert "- **Host:** solo.com" in texto
    assert "Hosts afectados" not in texto


def test_los_grupos_salen_de_lo_mas_urgente_a_lo_menos():
    hs = [
        hallazgo("spf_suave", "bajo", "a.com"),
        hallazgo("cert_vencido", "critico", "b.com"),
        hallazgo("cert_vencido", "critico", "c.com"),
        hallazgo("pqc_intercambio_clasico", "medio", "d.com"),
    ]
    inf = Informe.desde_hallazgos("Cliente", hs, momento="2026-06-01T00:00:00+00:00")
    assert [(g.prioridad, g.clave) for g in inf.grupos_de_accion] == [
        ("P1", "cert_vencido"),
        ("P3", "pqc_intercambio_clasico"),
        ("P4", "spf_suave"),
    ]
    assert inf.grupos_de_accion[0].hosts == ("b.com", "c.com")


def test_el_grupo_toma_el_esfuerzo_declarado_de_su_clave():
    hs = [hallazgo("cert_hash_roto", "alto", "a.com"), hallazgo("cert_hash_roto", "alto", "b.com")]
    inf = Informe.desde_hallazgos(
        "Cliente",
        hs,
        esfuerzos={"cert_hash_roto": "bajo"},
        momento="2026-06-01T00:00:00+00:00",
    )
    g = inf.grupos_de_accion[0]
    assert g.esfuerzo == "bajo"
    assert g.prioridad == "P1"
    assert g.plazo == PLAZOS["P1"]
    assert g.por_que_importa == POR_QUE_IMPORTA["cert_hash_roto"]
    assert isinstance(g, GrupoDeAccion)


def test_el_titulo_de_un_grupo_no_es_el_de_uno_de_sus_hosts():
    # El título del hallazgo trae la fecha o el algoritmo de ESE host. Usarlo
    # para encabezar un grupo de varios afirmaba el caso de uno sobre todos.
    a = Hallazgo(
        clave="cert_vencido",
        objetivo="a.com",
        titulo="El certificado venció hace 4267 días",
        severidad="critico",
        evidencia="a.com-openssl-aaa",
        detalle="Venció el 2015-04-12.",
    )
    b = Hallazgo(
        clave="cert_vencido",
        objetivo="b.com",
        titulo="El certificado venció hace 12 días",
        severidad="critico",
        evidencia="b.com-openssl-bbb",
        detalle="Venció el 2026-05-20.",
    )
    texto = Informe.desde_hallazgos(
        "Cliente", [a, b], momento="2026-06-01T00:00:00+00:00"
    ).markdown()
    assert "#### Certificado vencido" in texto
    assert "#### El certificado venció hace" not in texto
    # La fecha de cada uno sigue estando, pegada a su host.
    assert "**a.com** — El certificado venció hace 4267 días" in texto
    assert "**b.com** — El certificado venció hace 12 días" in texto
    # Y ningún "Qué pasa" común que afirme la fecha de uno solo.
    assert "Venció el 2015-04-12" not in texto
    assert "**Qué pasa.**" not in texto


def test_un_solo_host_si_trae_su_que_pasa():
    texto = Informe.desde_hallazgos(
        "Cliente",
        [hallazgo("cert_vencido", "critico", "a.com")],
        momento="2026-06-01T00:00:00+00:00",
    ).markdown()
    assert "#### Certificado vencido" in texto
    assert "**Qué pasa.** detalle de cert_vencido" in texto


def test_los_titulos_de_clase_son_cortos_y_sin_punto_final():
    for clave, titulo in TITULOS.items():
        assert titulo == titulo.strip() and titulo, clave
        assert not titulo.endswith("."), clave
        assert len(titulo) <= 60, clave


def test_una_confirmacion_en_varios_hosts_explica_una_sola_vez():
    hs = [
        hallazgo("cert_vigente", "informativo", "a.com"),
        hallazgo("cert_vigente", "informativo", "b.com"),
        hallazgo("cert_vigente", "informativo", "c.com"),
    ]
    texto = Informe.desde_hallazgos(
        "Cliente", hs, momento="2026-06-01T00:00:00+00:00"
    ).markdown()
    assert texto.count("_Por qué importa:_") == 1
    assert texto.count("_Qué hacer:_") == 1
    assert "#### Certificado vigente en la fecha de la revisión" in texto
    for h in hs:
        assert f"**{h.objetivo}**" in texto
        assert f"`{h.evidencia}`" in texto


def test_dos_recomendaciones_distintas_no_se_funden_en_una():
    # Si la misma clase pide cosas distintas en dos hosts, cada una va con su
    # host: elegir una por el grupo le daría al cliente la instrucción del
    # otro servidor.
    a = Hallazgo(
        clave="dns_sin_respuesta_util",
        objetivo="a.com",
        titulo="El DNS no respondió",
        severidad="informativo",
        evidencia="a.com-dig-aaa",
        recomendacion="Repetir la consulta desde otra red.",
    )
    b = Hallazgo(
        clave="dns_sin_respuesta_util",
        objetivo="b.com",
        titulo="El DNS no respondió",
        severidad="informativo",
        evidencia="b.com-dig-bbb",
        recomendacion="Confirmar con el proveedor de DNS.",
    )
    texto = Informe.desde_hallazgos(
        "Cliente", [a, b], momento="2026-06-01T00:00:00+00:00"
    ).markdown()
    assert "a.com: Repetir la consulta desde otra red." in texto
    assert "b.com: Confirmar con el proveedor de DNS." in texto


def test_una_clase_informativa_sin_recomendacion_no_inventa_una():
    h = Hallazgo(
        clave="dkim_no_observado",
        objetivo="a.com",
        titulo="No se observó DKIM",
        severidad="informativo",
        evidencia="a.com-dig-aaa",
    )
    texto = Informe.desde_hallazgos(
        "Cliente", [h], momento="2026-06-01T00:00:00+00:00"
    ).markdown()
    assert "_Qué hacer:_" not in texto
    assert "_Por qué importa:_" in texto
