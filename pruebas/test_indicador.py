"""Pruebas del indicador de avance poscuántico.

Varias de estas no comprueban un cálculo sino una propiedad del diseño: que el
indicador no se convierta en una calificación de seguridad ni en una
certificación, que es lo que el doc 00 prohíbe.
"""

import pytest

from pqd.escaneres.tls import ResultadoTLS
from pqd.indicador import (
    AFIRMACION,
    NIVELES,
    Indicador,
    NivelHost,
    comparar,
)


def res(objetivo, **cambios):
    base = dict(
        objetivo=objetivo,
        alcanzable=True,
        protocolo="TLSv1.3",
        grupo="X25519MLKEM768",
        firma_par="ecdsa_secp256r1_sha256",
        firma_certificado="ecdsa-with-SHA256",
        clase_pqc="hibrido",
        evidencia=f"ev-{objetivo}",
    )
    return ResultadoTLS(**{**base, **cambios})


CLASICO = dict(grupo="X25519", clase_pqc="clasico")
SIN_TLS13 = dict(protocolo="TLSv1.2", grupo=None, clase_pqc="desconocido")
CAIDO = dict(
    alcanzable=False,
    protocolo=None,
    grupo=None,
    firma_par=None,
    firma_certificado=None,
    clase_pqc="desconocido",
)


def indicador(*resultados, cliente="X"):
    return Indicador.desde_resultados(cliente, resultados, momento="2026-06-01T00:00:00+00:00")


# --- Clasificación por nivel --------------------------------------------


@pytest.mark.parametrize(
    "cambios,esperado",
    [
        ({}, "hibrido"),
        (dict(grupo="MLKEM768", clase_pqc="pq_puro"), "hibrido"),
        (CLASICO, "clasico"),
        (SIN_TLS13, "sin_tls13"),
        (CAIDO, "no_evaluable"),
        (dict(grupo=None, clase_pqc="desconocido"), "no_evaluable"),
    ],
)
def test_asigna_el_nivel(cambios, esperado):
    ind = indicador(res("a.com", **cambios))
    assert ind.hosts[0].nivel == esperado


def test_pq_completo_exige_firma_poscuantica():
    ind = indicador(
        res("a.com", firma_certificado="ML-DSA-65", firma_par="mldsa65")
    )
    assert ind.hosts[0].nivel == "pq_completo"


def test_la_firma_clasica_no_impide_el_nivel_hibrido():
    """Ninguna CA pública emite certificados PQC: si la firma clásica bajara
    el nivel, todos los clientes quedarían estancados sin poder hacer nada."""
    ind = indicador(res("a.com"))
    assert ind.hosts[0].nivel == "hibrido"
    assert ind.hosts[0].firma_poscuantica is False


# --- El titular es cobertura, no calificación ---------------------------


def test_avance_es_el_porcentaje_de_hosts_resistentes():
    ind = indicador(res("a.com"), res("b.com", **CLASICO))
    assert ind.avance == 50.0


def test_los_no_evaluables_no_entran_al_denominador_pero_se_cuentan():
    """Diluirlos en el denominador sería afirmar algo que no se midió."""
    ind = indicador(res("a.com"), res("b.com", **CAIDO))
    assert ind.avance == 100.0
    assert len(ind.no_evaluables) == 1
    assert ind.resumen()["hosts_no_evaluables"] == 1
    assert ind.resumen()["hosts_totales"] == 2


def test_sin_nada_evaluable_el_avance_es_desconocido_no_cero():
    ind = indicador(res("a.com", **CAIDO))
    assert ind.avance is None


def test_el_resumen_siempre_declara_su_alcance():
    assert indicador(res("a.com")).resumen()["afirmacion"] == AFIRMACION


def test_el_texto_del_indicador_nunca_afirma_seguridad():
    """Guardarraíl del doc 00: el producto no afirma que la empresa esté segura.

    Se revisan las etiquetas y acciones, que es el texto que el indicador
    genera. La afirmación de alcance se revisa aparte, porque ahí esas mismas
    palabras aparecen negadas y a propósito.
    """
    ind = indicador(res("a.com"), res("b.com", **CLASICO), res("c.com", **CAIDO))
    generado = " ".join(h.accion + " " + h.etiqueta for h in ind.hosts).lower()
    for prohibido in (
        "está segura",
        "es seguro",
        "garantiza",
        "certificación",
        "cumple",
    ):
        assert prohibido not in generado


def test_la_afirmacion_niega_explicitamente_ser_una_certificacion():
    texto = AFIRMACION.lower()
    assert "no constituye una certificación" in texto
    assert "no evalúa la seguridad general" in texto
    # Debe acotar la afirmación a lo observable y a una fecha.
    assert "desde internet" in texto and "fecha de la revisión" in texto


# --- Acciones -----------------------------------------------------------


def test_cada_nivel_nombra_una_accion():
    for h in indicador(
        res("a.com"), res("b.com", **CLASICO), res("c.com", **SIN_TLS13)
    ).hosts:
        assert h.accion.strip()


def test_las_proximas_acciones_van_de_lo_mas_urgente_a_lo_menos():
    ind = indicador(
        res("hibrido.com"),
        res("clasico.com", **CLASICO),
        res("viejo.com", **SIN_TLS13),
        res("caido.com", **CAIDO),
    )
    acciones = ind.proximas_acciones
    assert len(acciones) == 3
    assert "TLS 1.3" in acciones[0][0]
    assert acciones[0][1] == ["viejo.com"]
    assert "híbrido" in acciones[1][0]
    # El host que ya está en híbrido no genera acción pendiente.
    assert all("hibrido.com" not in hosts for _, hosts in acciones)


# --- Evidencia ----------------------------------------------------------


def test_un_nivel_sin_evidencia_es_un_error():
    with pytest.raises(ValueError, match="no tiene evidencia"):
        NivelHost(objetivo="a.com", nivel="hibrido", evidencia="")


def test_cada_host_conserva_su_evidencia():
    ind = indicador(res("a.com"), res("b.com", **CLASICO))
    assert {h.evidencia for h in ind.hosts} == {"ev-a.com", "ev-b.com"}


def test_rechaza_un_nivel_inventado():
    with pytest.raises(ValueError, match="nivel desconocido"):
        NivelHost(objetivo="a.com", nivel="excelente", evidencia="ev-1")


# --- Persistencia y comparación mes a mes -------------------------------


def test_sobrevive_al_viaje_por_disco(tmp_path):
    ind = indicador(res("a.com"), res("b.com", **CLASICO))
    recargado = Indicador.cargar(ind.guardar(tmp_path / "2026-06.json"))
    assert recargado.como_dict() == ind.como_dict()
    assert recargado.avance == ind.avance


def test_detecta_el_retroceso_a_configuracion_clasica():
    """La alerta que el doc 04 nombra explícitamente."""
    antes = indicador(res("a.com"))
    despues = indicador(res("a.com", **CLASICO))
    c = comparar(antes, despues)
    assert [x.clase for x in c.cambios] == ["retroceso"]
    assert c.delta_avance == -100.0
    assert c.merece_aviso
    assert "retrocedió" in c.retrocesos[0].descripcion


def test_detecta_mejora_sin_pedir_aviso():
    c = comparar(indicador(res("a.com", **CLASICO)), indicador(res("a.com")))
    assert [x.clase for x in c.cambios] == ["mejora"]
    assert c.delta_avance == 100.0
    # Una mejora es buena noticia, no una alerta.
    assert not c.merece_aviso


def test_detecta_hosts_nuevos_y_desaparecidos():
    c = comparar(
        indicador(res("viejo.com")),
        indicador(res("nuevo.com", **CLASICO)),
    )
    assert {x.objetivo: x.clase for x in c.cambios} == {
        "viejo.com": "desaparecido",
        "nuevo.com": "nuevo",
    }
    assert c.merece_aviso


def test_sin_cambios_no_merece_aviso():
    c = comparar(indicador(res("a.com")), indicador(res("a.com")))
    assert [x.clase for x in c.cambios] == ["sin_cambio"]
    assert not c.merece_aviso
    assert c.delta_avance == 0.0


def test_el_delta_es_desconocido_si_un_mes_no_se_pudo_evaluar():
    c = comparar(indicador(res("a.com", **CAIDO)), indicador(res("a.com")))
    assert c.delta_avance is None


def test_los_niveles_estan_ordenados_de_menos_a_mas_avanzado():
    ind = indicador(
        res("d.com"),
        res("c.com", **CLASICO),
        res("b.com", **SIN_TLS13),
        res("a.com", **CAIDO),
    )
    assert [h.nivel for h in ind.hosts] == [
        "no_evaluable",
        "sin_tls13",
        "clasico",
        "hibrido",
    ]
    assert list(ind.reparto) == list(NIVELES)
