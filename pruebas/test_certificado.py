"""Pruebas del escáner de certificados. No tocan la red."""

from datetime import date

import pytest

from pqd.escaneres.certificado import (
    DIAS_AVISO,
    DIAS_CRITICO,
    RSA_MINIMO,
    Certificado,
    ResultadoCertificado,
    _fecha,
    _nombres_san,
    analizar_saludo,
    cubre_el_nombre,
    hallazgos,
)

HOY = date(2026, 6, 1)


def cert(**cambios):
    base = dict(
        subject="CN = ejemplo.com",
        issuer="C = US, O = Let's Encrypt, CN = R3",
        nombre_comun="ejemplo.com",
        desde=date(2026, 5, 1),
        hasta=date(2026, 9, 1),
        firma="sha256WithRSAEncryption",
        tipo_llave="rsaEncryption",
        bits_llave=2048,
        nombres=("ejemplo.com", "www.ejemplo.com"),
    )
    return Certificado(**{**base, **cambios})


def resultado(**cambios):
    hoja = cambios.pop("hoja", None) or cert()
    base = dict(
        objetivo="ejemplo.com",
        alcanzable=True,
        cadena=(hoja,),
        codigo_verificacion=0,
        texto_verificacion="ok",
        evidencia="ev-1",
    )
    return ResultadoCertificado(**{**base, **cambios})


def claves(r, hoy=HOY):
    return {h.clave for h in hallazgos(r, hoy=hoy)}


def uno(r, clave, hoy=HOY):
    return next(h for h in hallazgos(r, hoy=hoy) if h.clave == clave)


# --- comodines de certificado --------------------------------------------


@pytest.mark.parametrize(
    "nombres,objetivo,esperado",
    [
        (("ejemplo.com",), "ejemplo.com", True),
        (("*.ejemplo.com",), "www.ejemplo.com", True),
        (("*.ejemplo.com",), "ejemplo.com", False),
        (("*.ejemplo.com",), "a.b.ejemplo.com", False),
        (("*.ejemplo.com",), "ejemplo.com.atacante.com", False),
        (("ejemplo.com",), "www.ejemplo.com", False),
        (("ejemplo.com", "*.ejemplo.com"), "ejemplo.com", True),
        (("EJEMPLO.COM",), "ejemplo.com", True),
        (("ejemplo.com.",), "ejemplo.com", True),
        ((), "ejemplo.com", False),
        (("*.com",), "ejemplo.com", True),
    ],
)
def test_el_comodin_del_certificado_cubre_una_sola_etiqueta(nombres, objetivo, esperado):
    assert cubre_el_nombre(nombres, objetivo) is esperado


def test_el_comodin_no_cubre_el_dominio_base():
    """`*.ejemplo.com` no cubre `ejemplo.com`. Aflojar esto afirmaría que un
    certificado cubre un nombre que ningún navegador aceptaría."""
    assert not cubre_el_nombre(("*.ejemplo.com",), "ejemplo.com")


def test_el_comodin_solo_vale_en_la_posicion_mas_a_la_izquierda():
    assert not cubre_el_nombre(("www.*.ejemplo.com",), "www.a.ejemplo.com")


# --- lectura de fechas ----------------------------------------------------


@pytest.mark.parametrize(
    "crudo,esperado",
    [
        ("Sep  1 12:00:00 2026 GMT", date(2026, 9, 1)),
        ("Sep 11 12:00:00 2026 GMT", date(2026, 9, 11)),
        ("Dec 31 23:59:59 2026 UTC", date(2026, 12, 31)),
        ("20260901120000", date(2026, 9, 1)),
    ],
)
def test_lee_las_fechas_de_openssl(crudo, esperado):
    assert _fecha(crudo) == esperado


@pytest.mark.parametrize("crudo", ["", "mañana", "Foo 99 2026", "notAfter"])
def test_una_fecha_que_no_se_pudo_leer_devuelve_none(crudo):
    """No se adivina: de una fecha ilegible no se calcula una vigencia."""
    assert _fecha(crudo) is None


# --- extensión de nombres -------------------------------------------------


def test_lee_los_nombres_de_la_extension():
    texto = (
        "        X509v3 Subject Alternative Name: \n"
        "            DNS:ejemplo.com, DNS:www.ejemplo.com, IP Address:1.2.3.4\n"
    )
    assert _nombres_san(texto) == ("ejemplo.com", "www.ejemplo.com")


def test_sin_extension_no_inventa_nombres():
    assert _nombres_san("Certificate:\n    Data:\n") == ()


# --- vigencia -------------------------------------------------------------


def test_un_certificado_vencido_es_critico():
    h = uno(resultado(hoja=cert(hasta=date(2026, 5, 20))), "cert_vencido")
    assert h.severidad == "critico"
    assert "12 días" in h.titulo
    # Lo que el cliente necesita entender: no es "menos seguro", está roto.
    assert "roto" in h.detalle


def test_un_certificado_que_vence_dentro_del_umbral_critico_es_alto():
    h = uno(
        resultado(hoja=cert(hasta=HOY.replace(day=1 + DIAS_CRITICO))),
        "cert_vence_muy_pronto",
    )
    assert h.severidad == "alto"


def test_un_certificado_que_vence_dentro_del_umbral_de_aviso_es_medio():
    h = uno(
        resultado(hoja=cert(hasta=date(2026, 6, 1 + DIAS_AVISO))), "cert_vence_pronto"
    )
    assert h.severidad == "medio"


def test_un_certificado_con_margen_es_informativo():
    h = uno(resultado(), "cert_vigente")
    assert h.severidad == "informativo"


def test_el_aviso_de_vencimiento_explica_que_la_renovacion_automatica_fallo():
    """El dato útil no es la fecha: es que si hay renovación automática,
    este aviso significa que no funcionó."""
    h = uno(resultado(hoja=cert(hasta=date(2026, 6, 10))), "cert_vence_pronto")
    assert "autom" in h.detalle


def test_sin_fecha_legible_no_se_afirma_nada_de_la_vigencia():
    cs = claves(resultado(hoja=cert(hasta=None)))
    assert "cert_vigencia_ilegible" in cs
    assert not any("vence" in c or "vencido" in c for c in cs)
    assert "No se afirma nada" in uno(
        resultado(hoja=cert(hasta=None)), "cert_vigencia_ilegible"
    ).detalle


def test_un_certificado_que_empieza_en_el_futuro_es_critico():
    h = uno(
        resultado(hoja=cert(desde=date(2026, 7, 1), hasta=date(2026, 12, 1))),
        "cert_aun_no_valido",
    )
    assert h.severidad == "critico"
    assert "reloj" in h.detalle


def test_el_vencido_le_gana_al_aun_no_valido():
    """Un certificado con las dos fechas mal se informa como vencido: es la
    condición que el visitante ve."""
    cs = claves(resultado(hoja=cert(desde=date(2026, 7, 1), hasta=date(2026, 5, 1))))
    assert "cert_vencido" in cs
    assert "cert_aun_no_valido" not in cs


def test_los_dias_restantes_son_none_sin_fecha():
    assert cert(hasta=None).dias_restantes(HOY) is None
    assert cert(hasta=date(2026, 6, 11)).dias_restantes(HOY) == 10


# --- cadena ---------------------------------------------------------------


def test_un_autofirmado_se_detecta_por_sujeto_igual_a_emisor():
    c = cert(subject="CN = ejemplo.com", issuer="CN = ejemplo.com")
    assert c.autofirmado
    assert "cert_autofirmado" in claves(resultado(hoja=c, codigo_verificacion=18))


def test_un_sujeto_vacio_no_se_toma_por_autofirmado():
    """Dos cadenas vacías son iguales; tomarlas por un autofirmado sería un
    hallazgo alto inventado."""
    assert not cert(subject="", issuer="").autofirmado


def test_una_cadena_incompleta_se_informa_como_medio_y_explica_el_sintoma():
    h = uno(resultado(codigo_verificacion=21, texto_verificacion="unable to verify the first certificate"), "cert_cadena_incompleta")
    assert h.severidad == "medio"
    # El síntoma por el que el cliente lo reconoce.
    assert "API" in h.detalle


def test_un_codigo_desconocido_no_se_informa_como_cadena_invalida():
    """El almacén de confianza del operador no es el del cliente. No se
    afirma que la cadena sea inválida: se dice que no se pudo verificar."""
    h = uno(
        resultado(codigo_verificacion=7, texto_verificacion="certificate signature failure"),
        "cert_cadena_no_verificable",
    )
    assert h.severidad == "informativo"
    assert "No se afirma" in h.detalle
    assert "almacén de confianza" in h.detalle


def test_una_cadena_verificada_no_genera_hallazgo_de_cadena():
    cs = claves(resultado())
    assert not any("cadena" in c or "autofirmado" in c for c in cs)


def test_sin_codigo_de_verificacion_no_se_concluye_nada_de_la_cadena():
    cs = claves(resultado(codigo_verificacion=None, texto_verificacion=None))
    assert not any("cadena" in c for c in cs)


def test_un_certificado_que_no_cubre_el_nombre_es_alto():
    h = uno(
        resultado(hoja=cert(nombres=("otro.com", "www.otro.com"))),
        "cert_nombre_no_cubierto",
    )
    assert h.severidad == "alto"
    assert h.datos["nombres"] == ["otro.com", "www.otro.com"]


def test_sin_nombres_legibles_no_se_afirma_que_falte_el_nombre():
    cs = claves(resultado(hoja=cert(nombres=())))
    assert "cert_nombres_ilegibles" in cs
    assert "cert_nombre_no_cubierto" not in cs


# --- algoritmo ------------------------------------------------------------


@pytest.mark.parametrize(
    "firma", ["sha1WithRSAEncryption", "md5WithRSAEncryption", "ecdsa-with-SHA1"]
)
def test_un_hash_roto_es_alto(firma):
    h = uno(resultado(hoja=cert(firma=firma)), "cert_hash_roto")
    assert h.severidad == "alto"


def test_el_hash_roto_se_distingue_de_lo_poscuantico():
    """Son problemas distintos y confundirlos arruina el mensaje: uno es
    rompible hoy, el otro es un riesgo futuro."""
    h = uno(resultado(hoja=cert(firma="sha1WithRSAEncryption")), "cert_hash_roto")
    assert "no tiene relación con lo poscuántico" in h.detalle.lower()


def test_sha256_no_genera_hallazgo_de_hash():
    assert "cert_hash_roto" not in claves(resultado())


def test_una_llave_rsa_corta_es_alto():
    h = uno(resultado(hoja=cert(bits_llave=1024)), "cert_llave_corta")
    assert h.severidad == "alto"
    assert "1024" in h.titulo


def test_rsa_en_el_minimo_no_genera_hallazgo():
    assert "cert_llave_corta" not in claves(resultado(hoja=cert(bits_llave=RSA_MINIMO)))


def test_una_curva_eliptica_de_256_bits_no_se_toma_por_llave_corta():
    """256 bits de curva elíptica son fuertes; compararlos con el mínimo de
    RSA daría un hallazgo alto falso en la mayoría de los sitios modernos."""
    c = cert(tipo_llave="id-ecPublicKey", bits_llave=256, firma="ecdsa-with-SHA256")
    assert "cert_llave_corta" not in claves(resultado(hoja=c))


def test_sin_bits_legibles_no_se_afirma_que_la_llave_sea_corta():
    assert "cert_llave_corta" not in claves(resultado(hoja=cert(bits_llave=None)))


# --- sin certificado ------------------------------------------------------


def test_sin_certificado_no_se_afirma_nada():
    r = resultado(alcanzable=False, cadena=())
    hs = hallazgos(r, hoy=HOY)
    assert [h.clave for h in hs] == ["cert_sin_certificado"]
    assert "No se afirma nada" in hs[0].detalle


# --- reglas no negociables ------------------------------------------------


def test_todo_hallazgo_lleva_evidencia():
    casos = [
        resultado(),
        resultado(alcanzable=False, cadena=()),
        resultado(hoja=cert(hasta=date(2026, 1, 1))),
        resultado(hoja=cert(hasta=None, nombres=(), bits_llave=None)),
        resultado(hoja=cert(firma="sha1WithRSAEncryption", bits_llave=1024)),
        resultado(codigo_verificacion=21),
        resultado(codigo_verificacion=7),
        resultado(hoja=cert(subject="CN = x", issuer="CN = x"), codigo_verificacion=18),
    ]
    for r in casos:
        for h in hallazgos(r, hoy=HOY):
            assert h.evidencia


def test_ningun_hallazgo_afirma_que_el_host_es_seguro():
    prohibidas = ("es seguro", "está seguro", "garantiza", "inmune", "certificamos")
    for r in (resultado(), resultado(alcanzable=False, cadena=()), resultado(codigo_verificacion=7)):
        for h in hallazgos(r, hoy=HOY):
            texto = f"{h.titulo} {h.detalle} {h.recomendacion}".lower()
            for frase in prohibidas:
                assert frase not in texto


def test_un_escaneo_no_puede_empezar_fuera_del_alcance(monkeypatch, tmp_path):
    """El alcance se valida ANTES de buscar openssl y de cualquier conexión."""
    from pqd.alcance import Alcance, ControlDeAlcance, ViolacionDeAlcance
    from pqd.auditoria import Auditoria
    from pqd.escaneres import certificado as mod
    from pqd.escaneres import saludo as mod_saludo
    from pqd.evidencia import AlmacenDeEvidencia

    alcance = Alcance(
        cliente="X",
        autorizacion="C",
        responsable="r@x.co",
        valido_desde=date(2026, 1, 1),
        valido_hasta=date(2026, 12, 31),
        dominios=("autorizado.com",),
    )
    aud = Auditoria(tmp_path / "aud.jsonl")
    ctl = ControlDeAlcance(alcance, aud)
    alm = AlmacenDeEvidencia(tmp_path / "ev", aud)

    def no_debe_llamarse(*a, **k):
        raise AssertionError("se buscó la herramienta antes de validar el alcance")

    # La captura vive en `saludo`, así que es ahí donde hay que vigilar que
    # no se busque la herramienta ni se conecte antes de validar el alcance.
    monkeypatch.setattr(mod, "_exigir_openssl", no_debe_llamarse)
    monkeypatch.setattr(mod_saludo, "exigir_herramienta", no_debe_llamarse)
    monkeypatch.setattr(mod_saludo, "_una_captura", no_debe_llamarse)
    with pytest.raises(ViolacionDeAlcance):
        mod.revisar("ajeno.com", ctl, alm, hoy=date(2026, 6, 1))


# --- regresiones encontradas revisando hosts reales -----------------------
#
# badssl.com publica subdominios expresamente para probar clientes TLS. Lo
# que siguen son observaciones de esas revisiones, no casos imaginados.

# Salida real de `openssl s_client` contra self-signed.badssl.com: el host
# negoció TLS 1.3 y cortó sin entregar certificado. Nótese la última línea.
SALUDO_CORTADO = """CONNECTED(00000005)
---
no peer certificate available
---
No client certificate CA names sent
Negotiated TLS1.3 group: <NULL>
---
SSL handshake has read 0 bytes and written 1553 bytes
Verification: OK
---
New, (NONE), Cipher is (NONE)
Protocol: TLSv1.3
This TLS version forbids renegotiation.
Verify return code: 0 (ok)
---
"""

SALUDO_SIN_HTTPS = """CONNECTED(00000005)
---
no certificate chain here
---
"""


def test_sin_certificado_no_se_declara_verificada():
    """openssl cierra con `Verify return code: 0 (ok)` incluso cuando el
    saludo se cortó y nunca llegó un certificado. Leer ese 0 como "la cadena
    verificó" fue el error: afirmaba una comprobación que no ocurrió.
    Observado contra self-signed.badssl.com."""
    r = resultado(alcanzable=False, cadena=(), codigo_verificacion=0, texto_verificacion="ok")
    assert not r.verificada


def test_un_saludo_cortado_no_guarda_el_codigo_de_verificacion():
    """Sin certificado no hubo verificación que informar, así que el
    resultado no se queda con el 0 que imprimió openssl."""
    r = analizar_saludo(SALUDO_CORTADO, "self-signed.ejemplo.com", "ev-1")
    assert r.cadena == ()
    assert not r.alcanzable
    assert r.codigo_verificacion is None
    assert r.texto_verificacion is None
    assert not r.verificada
    assert r.saludo_cortado


def test_un_saludo_cortado_se_distingue_de_un_host_sin_https():
    """Un corte intermitente no es un dato sobre el certificado: el mismo
    objetivo entregó tres certificados en una corrida y ninguno minutos
    después. El hallazgo pide repetir, no concluye."""
    cortado = hallazgos(analizar_saludo(SALUDO_CORTADO, "x.ejemplo.com", "ev-1"), hoy=HOY)
    sin_https = hallazgos(analizar_saludo(SALUDO_SIN_HTTPS, "x.ejemplo.com", "ev-2"), hoy=HOY)

    assert [h.clave for h in cortado] == ["cert_sin_certificado"]
    assert [h.clave for h in sin_https] == ["cert_sin_certificado"]
    assert "repetir" in cortado[0].recomendacion.lower()
    assert "No se afirma nada" in cortado[0].detalle
    assert cortado[0].datos["saludo_cortado"] is True
    assert sin_https[0].datos["saludo_cortado"] is False
    assert cortado[0].detalle != sin_https[0].detalle


def test_el_codigo_19_no_se_informa_como_autofirmado():
    """untrusted-root.badssl.com entrega una hoja `CN=*.badssl.com` emitida
    por otra entidad, y openssl devuelve 19, "self signed certificate in
    certificate chain". El 19 describe la raíz, no la hoja. Informarlo como
    "el certificado es autofirmado" era falso, y en severidad alta."""
    hoja = cert(
        subject="C = US, ST = California, O = BadSSL, CN = *.badssl.com",
        issuer="C = US, ST = California, O = BadSSL, CN = BadSSL Untrusted Root Certificate Authority",
        nombres=("*.badssl.com", "badssl.com"),
    )
    assert not hoja.autofirmado
    r = resultado(
        objetivo="untrusted-root.badssl.com",
        hoja=hoja,
        codigo_verificacion=19,
        texto_verificacion="self-signed certificate in certificate chain",
    )
    cs = claves(r)
    assert "cert_autofirmado" not in cs
    assert "cert_raiz_no_confiable" in cs


def test_la_raiz_no_confiable_es_medio_y_contempla_una_ca_interna():
    """Cualquier servidor cuya ancla no esté en el almacén de esta máquina
    dispara el 19, incluida una CA interna legítima. El hallazgo lo dice en
    vez de dar por hecho que está mal."""
    h = uno(
        resultado(
            hoja=cert(issuer="CN = CA Interna de la Empresa"),
            codigo_verificacion=19,
            texto_verificacion="self-signed certificate in certificate chain",
        ),
        "cert_raiz_no_confiable",
    )
    assert h.severidad == "medio"
    assert "CA interna" in h.detalle
    assert "no es autofirmada" in h.detalle


def test_el_codigo_18_si_se_informa_como_autofirmado():
    """El 18 sí describe la hoja: "self signed certificate"."""
    assert "cert_autofirmado" in claves(resultado(codigo_verificacion=18, texto_verificacion="self-signed certificate"))


def test_la_raiz_no_confiable_no_desplaza_los_demas_hallazgos():
    """Un host con raíz desconocida igual puede tener el certificado vencido;
    el 19 no debe tapar nada."""
    cs = claves(
        resultado(
            hoja=cert(hasta=date(2026, 1, 1)),
            codigo_verificacion=19,
            texto_verificacion="self-signed certificate in certificate chain",
        )
    )
    assert cs == {"cert_vencido", "cert_raiz_no_confiable"}


def test_el_codigo_de_vencimiento_no_se_repite_como_cadena_no_verificable():
    """expired.badssl.com salía con `cert_vencido` crítico y, además, un
    informativo diciendo que no se pudo verificar la cadena. El código 10 de
    openssl es "certificate has expired": el mismo hecho, contado dos veces y
    la segunda en términos vagos. El informe queda con un hallazgo por
    problema."""
    cs = claves(
        resultado(
            hoja=cert(hasta=date(2015, 4, 12), desde=date(2015, 4, 9)),
            codigo_verificacion=10,
            texto_verificacion="certificate has expired",
        )
    )
    assert cs == {"cert_vencido"}


def test_el_codigo_de_aun_no_valido_tampoco_se_repite():
    cs = claves(
        resultado(
            hoja=cert(desde=date(2027, 1, 1), hasta=date(2027, 6, 1)),
            codigo_verificacion=9,
            texto_verificacion="certificate is not yet valid",
        )
    )
    assert cs == {"cert_aun_no_valido"}


def test_un_sha1_en_un_intermedio_se_informa_aunque_la_hoja_este_bien():
    """sha1-intermediate.badssl.com entrega una hoja sha256 y un intermedio
    `CN=COMODO SSL CA` firmado con sha1WithRSAEncryption. Mirando solo la
    hoja el escáner no decía nada, y un cliente que valida la cadena
    completa rechaza la conexión igual."""
    hoja = cert(firma="sha256WithRSAEncryption")
    intermedio = cert(
        subject="C = GB, O = COMODO CA Limited, CN = COMODO SSL CA",
        issuer="C = SE, O = AddTrust AB, CN = AddTrust External CA Root",
        nombre_comun="comodo ssl ca",
        firma="sha1WithRSAEncryption",
    )
    r = resultado(hoja=hoja, cadena=(hoja, intermedio))
    h = uno(r, "cert_hash_roto_en_la_cadena")
    assert h.severidad == "alto"
    assert "cert_hash_roto" not in claves(r)
    assert h.datos["intermedios"] == [
        {"sujeto": "comodo ssl ca", "firma": "sha1WithRSAEncryption"}
    ]


def test_una_raiz_autofirmada_con_sha1_no_genera_hallazgo():
    """La raíz se confía por estar en el almacén, no por su firma. Muchas
    raíces vigentes siguen siendo sha1 autofirmadas; informarlas sería ruido
    sobre algo que no debilita la cadena."""
    hoja = cert()
    raiz = cert(
        subject="CN = Raiz Vieja",
        issuer="CN = Raiz Vieja",
        nombre_comun="raiz vieja",
        firma="sha1WithRSAEncryption",
    )
    assert raiz.autofirmado
    assert "cert_hash_roto_en_la_cadena" not in claves(resultado(hoja=hoja, cadena=(hoja, raiz)))


def test_una_llave_corta_en_un_intermedio_se_informa():
    hoja = cert()
    intermedio = cert(
        subject="CN = CA Intermedia",
        issuer="CN = Raiz",
        nombre_comun="ca intermedia",
        bits_llave=1024,
    )
    h = uno(resultado(hoja=hoja, cadena=(hoja, intermedio)), "cert_llave_corta_en_la_cadena")
    assert h.severidad == "alto"
    assert h.datos["intermedios"] == [{"sujeto": "ca intermedia", "bits": 1024}]


def test_una_cadena_moderna_no_genera_hallazgos_de_algoritmo():
    hoja = cert()
    intermedio = cert(subject="CN = R3", issuer="CN = ISRG Root X1", nombre_comun="r3")
    cs = claves(resultado(hoja=hoja, cadena=(hoja, intermedio)))
    assert not any("hash" in c or "llave" in c for c in cs)


def test_la_hoja_no_se_revisa_dos_veces_como_intermedio():
    """Una hoja con sha1 genera un solo hallazgo, el de la hoja."""
    hoja = cert(firma="sha1WithRSAEncryption")
    cs = claves(resultado(hoja=hoja, cadena=(hoja,)))
    assert "cert_hash_roto" in cs
    assert "cert_hash_roto_en_la_cadena" not in cs


def test_sin_openssl_se_dice_que_falta_la_herramienta():
    """Un binario ausente no se informa como un hallazgo del cliente."""
    from pqd.escaneres.certificado import HerramientaNoDisponible, _exigir_openssl

    with pytest.raises(HerramientaNoDisponible):
        _exigir_openssl("openssl-que-no-existe-en-ninguna-parte")
