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


# --- La ausencia de dato no es un cambio de estado ------------------------
#
# `no_evaluable` es el nivel más bajo de la escalera, así que compararlo por
# orden lo convierte en un escalón más y produce las dos afirmaciones falsas
# que estas pruebas prohíben. No es una hipótesis: era el comportamiento de
# `comparar` antes de estas pruebas.


def test_un_host_que_este_mes_no_respondio_no_retrocedio():
    """Decir "retrocedió de híbrido a no evaluable" es afirmar algo sobre la
    configuración del host a partir de no haber podido leerla. El host puede
    estar idéntico."""
    c = comparar(indicador(res("a.com")), indicador(res("a.com", **CAIDO)))
    cambio = c.cambios[0]

    assert cambio.clase == "sin_dato"
    assert not c.retrocesos
    assert "no se pudo medir" in cambio.descripcion
    assert "No se afirma nada" in cambio.descripcion
    # Perder de vista un host que antes se medía sí se avisa, como lo que es.
    assert c.merece_aviso


def test_poder_medir_un_host_por_primera_vez_no_es_una_mejora():
    """El mes pasado no había dato. Informar "mejoró a clásico" le dice al
    cliente que algo progresó en un host que es vulnerable."""
    c = comparar(
        indicador(res("a.com", **CAIDO)),
        indicador(res("a.com", **CLASICO)),
    )
    cambio = c.cambios[0]

    assert cambio.clase == "primera_medida"
    assert not c.mejoras
    assert "No es una mejora" in cambio.descripcion


def test_dos_meses_sin_poder_medir_no_piden_aviso():
    c = comparar(indicador(res("a.com", **CAIDO)), indicador(res("a.com", **CAIDO)))

    assert [x.clase for x in c.cambios] == ["sin_dato"]
    assert "sigue sin poderse medir" in c.cambios[0].descripcion
    assert not c.merece_aviso  # no es novedad: ya no se medía


def test_rechaza_una_clase_de_cambio_inventada():
    from pqd.indicador import CambioHost

    with pytest.raises(ValueError):
        CambioHost(
            objetivo="a.com",
            clase="empeoro_un_poco",
            nivel_anterior="hibrido",
            nivel_actual="clasico",
        )


# --- El delta de avance no se mueve porque cambió el denominador ----------


def test_el_avance_no_sube_porque_un_host_dejo_de_responder():
    """El caso que escondía la aritmética: dos hosts, uno híbrido y uno
    clásico, avance 50%. Al mes siguiente el clásico no responde: el avance
    crudo pasa a 100% y restar los dos porcentajes anuncia +50 puntos de
    progreso sin que nadie haya tocado un servidor."""
    antes = indicador(res("a.com"), res("b.com", **CLASICO))
    despues = indicador(res("a.com"), res("b.com", **CAIDO))
    c = comparar(antes, despues)

    assert antes.avance == 50.0
    assert despues.avance == 100.0  # el crudo de cada mes sigue disponible
    assert c.delta_avance == 0.0  # pero el delta se calcula a.com contra a.com
    assert c.base_comparable == ("a.com",)
    assert c.fuera_de_comparacion == ("b.com",)


def test_el_delta_tampoco_baja_porque_aparecio_un_host_nuevo():
    antes = indicador(res("a.com"))
    despues = indicador(res("a.com"), res("nuevo.com", **CLASICO))
    c = comparar(antes, despues)

    assert antes.avance == 100.0
    assert despues.avance == 50.0
    assert c.delta_avance == 0.0
    assert c.base_comparable == ("a.com",)
    # El host nuevo no desaparece del informe: se avisa aparte.
    assert c.merece_aviso
    assert [x.objetivo for x in c.nuevos] == ["nuevo.com"]


def test_el_delta_real_sigue_apareciendo():
    """La corrección no puede dejar ciego al indicador: un host que de verdad
    retrocede tiene que mover el delta."""
    antes = indicador(res("a.com"), res("b.com"))
    despues = indicador(res("a.com"), res("b.com", **CLASICO))
    c = comparar(antes, despues)

    assert c.delta_avance == -50.0
    assert [x.clase for x in c.retrocesos] == ["retroceso"]


def test_sin_un_host_medido_en_los_dos_meses_no_hay_delta():
    c = comparar(indicador(res("a.com")), indicador(res("b.com")))

    assert c.base_comparable == ()
    assert c.delta_avance is None


def test_el_resumen_de_la_comparacion_no_esconde_lo_que_no_se_midio():
    c = comparar(
        indicador(res("a.com"), res("b.com", **CLASICO)),
        indicador(res("a.com"), res("b.com", **CAIDO)),
    )
    r = c.resumen()

    assert r["delta_avance"] == 0.0
    assert r["base_comparable"] == ["a.com"]
    assert r["fuera_de_comparacion"] == ["b.com"]
    assert r["sin_dato"] and "no se pudo medir" in r["sin_dato"][0]
    assert r["merece_aviso"] is True


def test_cada_clase_de_cambio_se_describe_en_espanol_sin_afirmar_de_mas():
    """Las siete clases tienen que tener texto: una clase sin descripción
    llega al informe como `None` y nadie se entera hasta que el cliente lo
    lee. Y ninguna puede decir que el host está bien."""
    from pqd.indicador import CLASES

    casos = [
        comparar(indicador(res("a.com")), indicador(res("a.com"))),  # sin_cambio
        comparar(indicador(res("a.com")), indicador(res("a.com", **CLASICO))),
        comparar(indicador(res("a.com", **CLASICO)), indicador(res("a.com"))),
        comparar(indicador(res("a.com")), indicador(res("b.com"))),  # nuevo y desaparecido
        comparar(indicador(res("a.com")), indicador(res("a.com", **CAIDO))),
        comparar(indicador(res("a.com", **CAIDO)), indicador(res("a.com"))),
    ]
    vistas = set()
    for c in casos:
        for cambio in c.cambios:
            vistas.add(cambio.clase)
            d = cambio.descripcion
            assert d and cambio.objetivo in d
            assert "seguro" not in d.lower()

    assert vistas == set(CLASES)
