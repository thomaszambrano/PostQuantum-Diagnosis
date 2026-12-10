"""Pruebas del estado de una revisión y de su comparación mes a mes.

La mayoría no comprueba un cálculo sino una propiedad del diseño: que la
comparación no convierta la falta de dato en una buena noticia. Un hallazgo
que desaparece porque el host dejó de responder no está resuelto, y decirle
lo contrario al cliente es peor que no comparar nada.
"""

import json

import pytest

from pqd import __version__
from pqd.estado import (
    CLASES_DE_HALLAZGO,
    CambioDeHallazgo,
    CambioDeHost,
    Estado,
    EstadoHost,
    HallazgoRegistrado,
    comparar,
)
from pqd.evidencia import Hallazgo


def reg(clave, severidad="alto", titulo=None, evidencia="ev-1"):
    return HallazgoRegistrado(
        clave=clave,
        severidad=severidad,
        titulo=titulo or f"titulo de {clave}",
        evidencia=evidencia,
    )


def host(objetivo, *hallazgos, legible=True, evidencia=None):
    return EstadoHost(
        objetivo=objetivo,
        legible=legible,
        evidencia=evidencia or f"ev-{objetivo}",
        hallazgos=tuple(hallazgos),
    )


def estado(*hosts, cliente="X", momento="2026-06-01T00:00:00+00:00", version=None):
    return Estado(
        cliente=cliente,
        momento=momento,
        version=version or __version__,
        hosts=tuple(hosts),
    )


# --- La foto ---------------------------------------------------------------


def test_un_estado_sin_evidencia_es_un_error():
    with pytest.raises(ValueError, match="no se puede comparar"):
        EstadoHost(objetivo="a.com", legible=True, evidencia="")


def test_rechaza_una_severidad_inventada():
    with pytest.raises(ValueError):
        reg("cert_raro", severidad="preocupante")


def test_el_registro_se_queda_con_lo_comparable_y_no_con_el_texto():
    """`detalle` y `recomendacion` se redactan en el informe y se mejoran con
    el tiempo; compararlos produciría cambios que no son cambios."""
    h = Hallazgo(
        clave="cert_vencido",
        objetivo="a.com",
        titulo="El certificado venció",
        severidad="critico",
        evidencia="ev-a",
        detalle="texto que puede cambiar de redacción",
        recomendacion="otro texto que puede cambiar",
        datos={"dias": 30},
    )
    r = HallazgoRegistrado.desde(h)

    assert r.como_dict() == {
        "clave": "cert_vencido",
        "severidad": "critico",
        "titulo": "El certificado venció",
        "evidencia": "ev-a",
    }


def test_sobrevive_al_viaje_por_disco(tmp_path):
    e = estado(host("a.com", reg("cert_vencido", "critico")), host("b.com", legible=False))
    ruta = e.guardar(tmp_path / "junio" / "estado.json")
    recargado = Estado.cargar(ruta)

    assert recargado == e
    assert json.loads(ruta.read_text(encoding="utf-8"))["version"] == __version__


def test_la_foto_guarda_la_version_del_producto():
    """Para que la comparación pueda avisar que el escáner cambió."""
    assert estado().version == __version__


# --- Un hallazgo que desaparece no está resuelto --------------------------


def test_un_hallazgo_que_desaparece_con_el_host_legible_si_es_una_ausencia():
    c = comparar(
        estado(host("a.com", reg("cert_vencido", "critico"))),
        estado(host("a.com")),
    )
    cambio = c.cambios[0]

    assert cambio.clase == "resuelto"
    assert "ya no aparece" in cambio.descripcion
    assert "la ausencia es un dato" in cambio.descripcion
    assert not c.merece_aviso  # buena noticia, no alerta


def test_un_hallazgo_que_desaparece_porque_el_host_no_respondio_no_esta_resuelto():
    """El caso que este módulo existe para no equivocar: el hallazgo puede
    seguir ahí entero y la revisión no tiene forma de saberlo."""
    c = comparar(
        estado(host("a.com", reg("cert_vencido", "critico"))),
        estado(host("a.com", legible=False)),
    )
    cambio = c.cambios[0]

    assert cambio.clase == "sin_dato"
    assert not c.resueltos
    assert "no se pudo comprobar si sigue" in cambio.descripcion
    assert "no se afirma que esté resuelto" in cambio.descripcion
    # Perder de vista un host que antes se leía se avisa.
    assert c.merece_aviso


def test_un_hallazgo_que_aparece_tras_un_mes_ilegible_no_se_informa_como_nuevo():
    """El mes pasado no se pudo leer el host, así que el hallazgo puede llevar
    años ahí. Decir "apareció" insinúa un cambio reciente del cliente."""
    c = comparar(
        estado(host("a.com", legible=False)),
        estado(host("a.com", reg("cert_vencido", "critico"))),
    )
    cambio = c.cambios[0]

    assert cambio.clase == "primera_lectura"
    assert not c.aparecidos
    assert "primera revisión que pudo leer" in cambio.descripcion


def test_dos_meses_ilegibles_no_resuelven_ni_estrenan_nada():
    c = comparar(
        estado(host("a.com", reg("cert_vencido", "critico"), legible=False)),
        estado(host("a.com", legible=False)),
    )

    assert [x.clase for x in c.cambios] == ["sin_dato"]
    assert not c.resueltos and not c.aparecidos


# --- Lo que sí es un cambio ----------------------------------------------


def test_un_hallazgo_nuevo_sobre_un_host_que_ya_se_leia_si_aparecio():
    c = comparar(
        estado(host("a.com")),
        estado(host("a.com", reg("cert_vencido", "critico"))),
    )

    assert [x.clase for x in c.cambios] == ["aparecio"]
    assert c.merece_aviso
    assert "apareció" in c.aparecidos[0].descripcion


def test_un_hallazgo_informativo_nuevo_no_despierta_al_agente():
    """Un `cert_vigente` que aparece no es una alerta. El #18 avisa cosas que
    merecen la atención del cliente, no cada movimiento del informe."""
    c = comparar(
        estado(host("a.com")),
        estado(host("a.com", reg("cert_vigente", "informativo"))),
    )

    assert [x.clase for x in c.cambios] == ["aparecio"]
    assert not c.merece_aviso


def test_la_severidad_que_sube_es_un_cambio_y_avisa():
    c = comparar(
        estado(host("a.com", reg("cert_por_vencer", "medio"))),
        estado(host("a.com", reg("cert_por_vencer", "critico"))),
    )
    cambio = c.cambios[0]

    assert cambio.clase == "cambio_de_severidad"
    assert cambio.severidad_anterior == "medio"
    assert cambio.severidad_actual == "critico"
    assert "pasó de medio a critico" in cambio.descripcion
    assert c.merece_aviso


def test_la_severidad_que_baja_no_avisa():
    c = comparar(
        estado(host("a.com", reg("cert_por_vencer", "critico"))),
        estado(host("a.com", reg("cert_por_vencer", "medio"))),
    )

    assert [x.clase for x in c.cambios] == ["cambio_de_severidad"]
    assert not c.merece_aviso


def test_un_hallazgo_igual_en_los_dos_meses_persiste_y_no_abulta_el_informe():
    c = comparar(
        estado(host("a.com", reg("cert_vencido", "critico"))),
        estado(host("a.com", reg("cert_vencido", "critico"))),
    )

    assert [x.clase for x in c.cambios] == ["persiste"]
    assert not c.merece_aviso
    # El resumen lo cuenta, no lo lista: son los que ya están en el informe.
    assert c.resumen()["persistentes"] == 1


def test_cada_cambio_conserva_la_evidencia_de_los_dos_meses():
    """Sin esto, una comparación no se puede comprobar: hay que poder volver
    a la salida cruda de cada mes."""
    c = comparar(
        estado(host("a.com", reg("cert_vencido", "critico", evidencia="ev-mayo"))),
        estado(host("a.com", reg("cert_vencido", "critico", evidencia="ev-junio"))),
    )
    cambio = c.cambios[0]

    assert cambio.evidencia_anterior == "ev-mayo"
    assert cambio.evidencia_actual == "ev-junio"


# --- Hosts que entran y salen de la revisión ------------------------------


def test_un_host_que_entra_no_inventa_hallazgos_aparecidos():
    """Listar todos sus hallazgos como aparecidos sería inventar un
    movimiento: no hay mes anterior con el que comparar."""
    c = comparar(
        estado(host("a.com")),
        estado(host("a.com"), host("nuevo.com", reg("cert_vencido", "critico"))),
    )

    assert not c.cambios  # a.com no tenía hallazgos y nuevo.com no se compara
    assert [x.clase for x in c.cambios_de_host] == ["host_nuevo"]
    assert c.merece_aviso


def test_un_host_que_sale_no_resuelve_sus_hallazgos():
    c = comparar(
        estado(host("a.com", reg("cert_vencido", "critico")), host("b.com")),
        estado(host("b.com")),
    )

    assert not c.resueltos
    assert [(x.objetivo, x.clase) for x in c.cambios_de_host] == [
        ("a.com", "host_retirado")
    ]
    assert c.merece_aviso


def test_rechaza_clases_inventadas():
    with pytest.raises(ValueError):
        CambioDeHost(objetivo="a.com", clase="se_fue_un_rato")
    with pytest.raises(ValueError):
        CambioDeHallazgo(
            objetivo="a.com",
            clave="x",
            clase="medio_resuelto",
            severidad_anterior="alto",
            severidad_actual=None,
            titulo="t",
            evidencia_anterior="ev",
            evidencia_actual=None,
        )


# --- El producto también cambia entre dos meses --------------------------


def test_avisa_cuando_las_dos_revisiones_salieron_de_versiones_distintas():
    """Pasó en este repositorio: el escáner de certificados empezó a mirar
    los intermedios y todos los hallazgos de la cadena "aparecieron" el mismo
    mes sin que nadie tocara un servidor."""
    c = comparar(
        estado(host("a.com"), version="0.1.0"),
        estado(host("a.com", reg("cert_hash_roto_en_la_cadena", "alto")), version="0.2.0"),
    )

    assert not c.misma_version
    aviso = c.advertencia_de_version
    assert "0.1.0" in aviso and "0.2.0" in aviso
    assert "puede venir del escáner y no del host" in aviso
    assert c.resumen()["advertencia_de_version"] == aviso


def test_sin_cambio_de_version_no_hay_advertencia():
    c = comparar(estado(host("a.com")), estado(host("a.com")))

    assert c.misma_version
    assert c.advertencia_de_version is None


# --- Propiedades del diseño ----------------------------------------------


def test_cada_clase_de_hallazgo_tiene_texto_y_ninguna_afirma_seguridad():
    casos = [
        comparar(estado(host("a.com")), estado(host("a.com", reg("x")))),
        comparar(estado(host("a.com", reg("x"))), estado(host("a.com"))),
        comparar(estado(host("a.com", reg("x"))), estado(host("a.com", reg("x")))),
        comparar(
            estado(host("a.com", reg("x", "medio"))),
            estado(host("a.com", reg("x", "alto"))),
        ),
        comparar(
            estado(host("a.com", reg("x"))), estado(host("a.com", legible=False))
        ),
        comparar(estado(host("a.com", legible=False)), estado(host("a.com", reg("x")))),
    ]
    vistas = set()
    for c in casos:
        for cambio in c.cambios:
            vistas.add(cambio.clase)
            d = cambio.descripcion
            assert d and cambio.objetivo in d
            assert "seguro" not in d.lower()
            assert "certifica" not in d.lower()

    assert vistas == set(CLASES_DE_HALLAZGO)


def test_el_resumen_no_esconde_lo_que_no_se_pudo_comprobar():
    c = comparar(
        estado(
            host("a.com", reg("cert_vencido", "critico")),
            host("b.com", reg("cert_hash_roto", "alto")),
        ),
        estado(host("a.com"), host("b.com", legible=False)),
    )
    r = c.resumen()

    assert len(r["resueltos"]) == 1 and "a.com" in r["resueltos"][0]
    assert len(r["sin_dato"]) == 1 and "b.com" in r["sin_dato"][0]
    assert r["merece_aviso"] is True
    assert r["momento_anterior"] and r["momento_actual"]


# --- De la revisión a la foto --------------------------------------------

# Capturas sin certificado, para que los analizadores de verdad corran sin
# que nadie llame a `openssl`: el guardia de subprocesos de `conftest` haría
# fallar la prueba si alguno lo intentara.
SALUDO_HIBRIDO_SIN_CERT = """CONNECTED(00000005)
---
Protocol: TLSv1.3
Negotiated TLS1.3 group: X25519MLKEM768
---
"""

SALUDO_CORTADO = """CONNECTED(00000005)
---
no peer certificate available
---
SSL handshake has read 0 bytes and written 1553 bytes
---
New, (NONE), Cipher is (NONE)
Protocol: TLSv1.3
---
"""


def revision_de(objetivo, salida, evidencia="ev-x", intentos=1):
    from pqd.escaneres import certificado as esc_certificado
    from pqd.escaneres import saludo as esc_saludo
    from pqd.escaneres import tls as esc_tls
    from pqd.revision import RevisionDeHost

    s = esc_saludo.Saludo(
        objetivo=objetivo,
        salida=salida,
        evidencia=evidencia,
        evidencias=tuple(f"{evidencia}-{i}" for i in range(intentos)),
    )
    return RevisionDeHost(
        objetivo=objetivo,
        saludo=s,
        tls=esc_tls.analizar_saludo(salida, objetivo, evidencia),
        certificado=esc_certificado.analizar_saludo(salida, objetivo, evidencia),
    )


def test_la_foto_sale_de_las_revisiones_con_sus_hallazgos():
    e = Estado.desde_revisiones(
        "Cliente",
        [
            revision_de("b.com", SALUDO_CORTADO, evidencia="ev-b"),
            revision_de("a.com", SALUDO_HIBRIDO_SIN_CERT, evidencia="ev-a"),
        ],
        momento="2026-06-01T00:00:00+00:00",
    )

    # Ordenada por objetivo, para que dos fotos del mismo mes sean iguales.
    assert [h.objetivo for h in e.hosts] == ["a.com", "b.com"]
    a, b = e.hosts
    assert a.legible and not b.legible
    assert [h.objetivo for h in e.legibles] == ["a.com"]
    assert "pqc_intercambio_resistente" in {h.clave for h in a.hallazgos}
    assert {h.clave for h in b.hallazgos} == {"tls_sin_respuesta"}
    # Cada hallazgo registrado conserva la evidencia de su captura.
    assert {h.evidencia for h in a.hallazgos} == {"ev-a"}


def test_dos_fotos_de_revisiones_reales_se_comparan_sin_inventar_nada():
    """El host híbrido deja de responder al mes siguiente. Lo que no puede
    pasar es que sus hallazgos se informen como resueltos."""
    mayo = Estado.desde_revisiones(
        "Cliente",
        [revision_de("a.com", SALUDO_HIBRIDO_SIN_CERT, evidencia="ev-mayo")],
        momento="2026-05-01T00:00:00+00:00",
    )
    junio = Estado.desde_revisiones(
        "Cliente",
        [revision_de("a.com", SALUDO_CORTADO, evidencia="ev-junio")],
        momento="2026-06-01T00:00:00+00:00",
    )
    c = comparar(mayo, junio)

    assert not c.resueltos
    assert {x.clase for x in c.cambios} == {"sin_dato", "aparecio"}

    # Los hallazgos poscuánticos de mayo quedan sin dato: junio no pudo leer
    # el host, así que no se afirma que se hayan resuelto.
    assert all(x.clase == "sin_dato" for x in c.cambios if x.clave.startswith("pqc_"))

    # `tls_sin_respuesta` sí apareció, y eso es exacto: es un hallazgo sobre
    # lo observado, no sobre una propiedad oculta del host. En mayo el host
    # respondió y en junio no; ese cambio se midió en los dos meses.
    nuevo = next(x for x in c.cambios if x.clave == "tls_sin_respuesta")
    assert nuevo.clase == "aparecio"
    assert nuevo.evidencia_anterior is None and nuevo.evidencia_actual == "ev-junio"
    assert c.merece_aviso


def test_los_registros_conservan_el_orden_de_severidad_del_informe():
    """`orden` es lo que permite priorizar la lista de cambios igual que el
    informe prioriza los hallazgos."""
    assert reg("x", "critico").orden > reg("x", "alto").orden
    assert reg("x", "informativo").orden == 0


def test_los_cambios_de_host_se_describen_en_espanol():
    assert "host nuevo" in CambioDeHost(objetivo="a.com", clase="host_nuevo").descripcion
    assert "ya no está" in CambioDeHost(objetivo="a.com", clase="host_retirado").descripcion
