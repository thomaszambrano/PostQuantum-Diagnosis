"""Pruebas del escáner de correo. No tocan la red: parseo y hallazgos."""

from datetime import date

import pytest

from pqd.escaneres.correo import (
    LIMITE_CONSULTAS_SPF,
    SELECTORES,
    ResultadoCorreo,
    _analizar_dmarc,
    _cadenas_txt,
    _consultas_spf,
    _politica_spf,
    _seccion_respuesta,
    destino_redirect,
    dkim_estado,
    hallazgos,
)


def resultado(**cambios):
    base = dict(
        objetivo="ejemplo.com",
        estado_dns="NOERROR",
        mx=("mx1.ejemplo.com",),
        mx_nulo=False,
        spf="v=spf1 include:_spf.google.com -all",
        spf_registros=1,
        spf_politica="fail",
        spf_consultas=1,
        spf_redirect=None,
        dmarc="v=DMARC1; p=reject; rua=mailto:a@ejemplo.com",
        dmarc_politica="reject",
        dmarc_pct=None,
        dmarc_rua=True,
        dkim_observados=("google",),
        dkim_revocados=(),
        dkim_probados=SELECTORES,
        evidencia_mx="ev-mx",
        evidencia_spf="ev-spf",
        evidencia_dmarc="ev-dmarc",
        evidencia_dkim="ev-dkim",
    )
    return ResultadoCorreo(**{**base, **cambios})


def claves(r):
    return {h.clave for h in hallazgos(r)}


# --- parseo de la salida de dig ------------------------------------------


RESPUESTA_DIG = """
; <<>> DiG 9.10.6 <<>> TXT ejemplo.com
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4242
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1

;; QUESTION SECTION:
;ejemplo.com.\t\t\tIN\tTXT

;; ANSWER SECTION:
ejemplo.com.\t\t300\tIN\tTXT\t"v=spf1 include:_spf.google.com -all"
ejemplo.com.\t\t300\tIN\tTXT\t"docusign=abc123"

;; ADDITIONAL SECTION:
ejemplo.com.\t\t300\tIN\tTXT\t"no-debe-leerse"

;; Query time: 31 msec
"""


def test_lee_solo_la_seccion_de_respuesta():
    """Un TXT en otra sección no es una respuesta a lo que se preguntó."""
    seccion = _seccion_respuesta(RESPUESTA_DIG)
    valores = _cadenas_txt(seccion)
    assert "no-debe-leerse" not in valores
    assert "v=spf1 include:_spf.google.com -all" in valores


def test_sin_seccion_de_respuesta_no_inventa_valores():
    assert _seccion_respuesta(";; ->>HEADER<<- status: NXDOMAIN\n") == ""
    assert _cadenas_txt("") == ()


def test_une_las_cadenas_de_un_txt_partido():
    """El DNS parte un TXT largo en trozos de 255; unirlos mal cortaría un
    mecanismo del SPF por la mitad."""
    linea = (
        'ejemplo.com.\t300\tIN\tTXT\t"v=spf1 include:uno.com " '
        '"include:dos.com -all"'
    )
    assert _cadenas_txt(linea) == ("v=spf1 include:uno.com include:dos.com -all",)


# --- política de SPF ------------------------------------------------------


@pytest.mark.parametrize(
    "registro,esperado",
    [
        ("v=spf1 -all", "fail"),
        ("v=spf1 ~all", "softfail"),
        ("v=spf1 ?all", "neutral"),
        ("v=spf1 +all", "pass"),
        ("v=spf1 all", "pass"),
        ("v=spf1 include:uno.com", None),
        ("v=spf1 ip4:1.2.3.4 -ALL", "fail"),
    ],
)
def test_lee_la_politica_del_spf(registro, esperado):
    assert _politica_spf(registro) == esperado


def test_un_all_bare_se_trata_como_mas_all():
    """`all` sin calificador es `+all`: autoriza a todo internet. Tratarlo
    como ausencia de política ocultaría el peor caso posible."""
    assert _politica_spf("v=spf1 include:uno.com all") == "pass"


def test_gana_el_ultimo_all_del_registro():
    """En SPF gana el último mecanismo que casa, y `all` casa siempre."""
    assert _politica_spf("v=spf1 -all ~all") == "softfail"


# --- límite de consultas DNS del SPF -------------------------------------


def test_cuenta_los_mecanismos_que_consultan_dns():
    registro = (
        "v=spf1 ip4:1.2.3.4 include:a.com include:b.com a:c.com mx:d.com "
        "exists:e.com ptr:f.com -all"
    )
    # ip4 no consulta DNS; los otros seis sí.
    assert _consultas_spf(registro) == 6


def test_no_cuenta_los_mecanismos_sin_consulta():
    assert _consultas_spf("v=spf1 ip4:1.2.3.4 ip6:::1 -all") == 0


def test_el_conteo_ignora_el_calificador():
    assert _consultas_spf("v=spf1 ~include:a.com -include:b.com -all") == 2


def test_solo_reclama_el_limite_cuando_la_cota_inferior_ya_lo_pasa():
    """El conteo no sigue los `include`, así que es una cota inferior. Con
    el límite no superado no se puede afirmar nada."""
    assert "spf_demasiadas_consultas" not in claves(
        resultado(spf_consultas=LIMITE_CONSULTAS_SPF)
    )
    assert "spf_demasiadas_consultas" in claves(
        resultado(spf_consultas=LIMITE_CONSULTAS_SPF + 1)
    )


def test_el_hallazgo_del_limite_admite_que_el_numero_es_una_cota_inferior():
    h = next(
        h
        for h in hallazgos(resultado(spf_consultas=14))
        if h.clave == "spf_demasiadas_consultas"
    )
    assert "cota" in h.detalle.lower()


# --- DMARC ----------------------------------------------------------------


@pytest.mark.parametrize(
    "registro,politica,pct,rua",
    [
        ("v=DMARC1; p=reject; rua=mailto:a@b.co", "reject", None, True),
        ("v=DMARC1; p=none", "none", None, False),
        ("v=DMARC1;p=quarantine;pct=25", "quarantine", 25, False),
        ("v=DMARC1; P=REJECT", "reject", None, False),
        ("v=DMARC1; p=reject; pct=abc", "reject", None, False),
        ("v=DMARC1", None, None, False),
    ],
)
def test_analiza_el_dmarc(registro, politica, pct, rua):
    assert _analizar_dmarc(registro) == (politica, pct, rua)


# --- hallazgos de SPF -----------------------------------------------------


def test_spf_ausente_es_un_hallazgo():
    assert "spf_ausente" in claves(resultado(spf=None, spf_politica=None, spf_registros=0))


def test_mas_all_es_mas_grave_que_la_ausencia_de_spf():
    """+all es peor que no tener SPF: le da un resultado favorable a un
    remitente falsificado ante un receptor que sí valida."""
    permisivo = next(
        h
        for h in hallazgos(resultado(spf="v=spf1 +all", spf_politica="pass"))
        if h.clave == "spf_permite_a_cualquiera"
    )
    ausente = next(
        h
        for h in hallazgos(resultado(spf=None, spf_politica=None, spf_registros=0))
        if h.clave == "spf_ausente"
    )
    assert permisivo.orden > ausente.orden


def test_la_ausencia_y_lo_permisivo_son_hallazgos_distintos():
    """El doc del issue lo pide explícitamente: no se confunden."""
    assert claves(resultado(spf=None, spf_politica=None, spf_registros=0)) & {
        "spf_ausente"
    }
    assert claves(resultado(spf="v=spf1 +all", spf_politica="pass")) & {
        "spf_permite_a_cualquiera"
    }


def test_dos_registros_spf_dejan_el_dominio_sin_spf_efectivo():
    assert "spf_duplicado" in claves(resultado(spf_registros=2))


def test_spf_sin_all_se_informa_como_sin_cierre():
    assert "spf_sin_cierre" in claves(
        resultado(spf="v=spf1 include:uno.com", spf_politica=None)
    )


def test_spf_suave_es_bajo_y_no_se_presenta_como_falla():
    h = next(
        h
        for h in hallazgos(resultado(spf="v=spf1 ~all", spf_politica="softfail"))
        if h.clave == "spf_suave"
    )
    assert h.severidad == "bajo"
    assert "no es una falla" in h.detalle


def test_spf_estricto_es_informativo():
    h = next(h for h in hallazgos(resultado()) if h.clave == "spf_estricto")
    assert h.severidad == "informativo"


# --- hallazgos de DMARC ---------------------------------------------------


def test_dmarc_ausente_explica_por_que_el_spf_no_alcanza():
    h = next(
        h
        for h in hallazgos(resultado(dmarc=None, dmarc_politica=None, dmarc_rua=False))
        if h.clave == "dmarc_ausente"
    )
    # La distinción que el cliente no conoce: SPF valida el sobre, no el
    # remitente que la persona lee.
    assert "De" in h.detalle


def test_p_none_no_se_presenta_como_proteccion():
    h = next(
        h
        for h in hallazgos(
            resultado(dmarc="v=DMARC1; p=none", dmarc_politica="none", dmarc_rua=False)
        )
        if h.clave == "dmarc_sin_accion"
    )
    assert h.severidad == "medio"
    assert "no bloquea" in h.titulo


def test_p_none_sin_rua_senala_que_ni_siquiera_se_observa():
    h = next(
        h
        for h in hallazgos(
            resultado(dmarc="v=DMARC1; p=none", dmarc_politica="none", dmarc_rua=False)
        )
        if h.clave == "dmarc_sin_accion"
    )
    assert "rua" in h.detalle


def test_p_none_con_rua_no_repite_el_reclamo_de_los_informes():
    h = next(
        h
        for h in hallazgos(
            resultado(
                dmarc="v=DMARC1; p=none; rua=mailto:a@b.co",
                dmarc_politica="none",
                dmarc_rua=True,
            )
        )
        if h.clave == "dmarc_sin_accion"
    )
    assert "rua" not in h.detalle


def test_quarantine_es_menos_grave_que_none():
    q = next(
        h
        for h in hallazgos(resultado(dmarc_politica="quarantine"))
        if h.clave == "dmarc_parcial"
    )
    n = next(
        h
        for h in hallazgos(resultado(dmarc_politica="none", dmarc_rua=False))
        if h.clave == "dmarc_sin_accion"
    )
    assert q.orden < n.orden


def test_un_pct_bajo_con_politica_estricta_se_informa():
    assert "dmarc_parcialmente_aplicado" in claves(resultado(dmarc_pct=20))


def test_un_pct_bajo_con_p_none_no_agrega_nada():
    """Con p=none el pct es irrelevante: no hay acción que aplicar al 20%."""
    assert "dmarc_parcialmente_aplicado" not in claves(
        resultado(dmarc_politica="none", dmarc_pct=20, dmarc_rua=False)
    )


def test_pct_100_no_genera_hallazgo():
    assert "dmarc_parcialmente_aplicado" not in claves(resultado(dmarc_pct=100))


# --- DKIM: lo que no se puede afirmar ------------------------------------


def test_no_observar_dkim_no_se_informa_como_ausencia():
    """El error que este módulo existe para no cometer: un informe que diga
    'su dominio no tiene DKIM' cuando lo tiene bajo un selector propio."""
    h = next(
        h
        for h in hallazgos(resultado(dkim_observados=()))
        if h.clave == "dkim_no_observado"
    )
    assert h.clave != "dkim_ausente"
    assert h.severidad == "informativo"
    assert "no significa" in h.detalle.lower()
    assert "no existe forma de enumerarlos" in h.detalle


def test_el_hallazgo_de_dkim_dice_cuantos_selectores_se_probaron():
    h = next(
        h
        for h in hallazgos(resultado(dkim_observados=()))
        if h.clave == "dkim_no_observado"
    )
    assert str(len(SELECTORES)) in h.detalle
    assert h.datos["selectores_probados"] == list(SELECTORES)


def test_ningun_hallazgo_de_dkim_afirma_algo_sobre_la_llave():
    """Desde afuera no se ve la longitud ni la rotación de la llave."""
    for r in (resultado(), resultado(dkim_observados=())):
        for h in hallazgos(r):
            if "dkim" in h.clave:
                assert "longitud" not in h.recomendacion.lower()
                assert "1024" not in h.detalle


def test_dkim_observado_nombra_los_selectores():
    h = next(
        h
        for h in hallazgos(resultado(dkim_observados=("google", "selector1")))
        if h.clave == "dkim_observado"
    )
    assert "google" in h.titulo and "selector1" in h.titulo


# --- un fallo de DNS no es una ausencia ----------------------------------


@pytest.mark.parametrize("estado", ["SERVFAIL", "REFUSED", "SIN_RESPUESTA", "TIMEOUT"])
def test_sin_respuesta_dns_no_se_afirma_nada_de_la_configuracion(estado):
    """El mismo principio que `<NULL>` en el escáner TLS: no concluir desde
    un fallo de la herramienta."""
    hs = hallazgos(resultado(estado_dns=estado, spf=None, dmarc=None))
    assert [h.clave for h in hs] == ["dns_sin_respuesta_util"]
    assert all("ausente" not in h.clave for h in hs)


def test_nxdomain_si_es_concluyente():
    """Un dominio que no existe sí permite concluir: no hay registros."""
    hs = claves(resultado(estado_dns="NXDOMAIN", spf=None, dmarc=None, mx=(), dkim_observados=()))
    assert "dns_sin_respuesta_util" not in hs
    assert "spf_ausente" in hs


def test_el_hallazgo_de_dns_fallido_dice_que_no_afirma_nada():
    h = hallazgos(resultado(estado_dns="SERVFAIL"))[0]
    assert "No se afirma nada" in h.detalle


# --- dominio parqueado ----------------------------------------------------


def test_un_dominio_sin_mx_y_sin_proteccion_es_un_hallazgo():
    assert "dominio_sin_correo_desprotegido" in claves(
        resultado(mx=(), spf=None, spf_politica=None, spf_registros=0)
    )


def test_un_dominio_sin_mx_pero_cerrado_no_genera_el_hallazgo():
    assert "dominio_sin_correo_desprotegido" not in claves(resultado(mx=()))


def test_un_dominio_con_mx_no_se_trata_como_parqueado():
    assert "dominio_sin_correo_desprotegido" not in claves(
        resultado(spf=None, spf_politica=None, spf_registros=0)
    )


def test_la_recomendacion_del_parqueado_no_rompe_envios_legitimos():
    h = next(
        h
        for h in hallazgos(resultado(mx=(), spf=None, spf_politica=None, spf_registros=0))
        if h.clave == "dominio_sin_correo_desprotegido"
    )
    assert "-all" in h.recomendacion


# --- reglas no negociables ------------------------------------------------


def test_todo_hallazgo_lleva_evidencia():
    for r in (
        resultado(),
        resultado(spf=None, dmarc=None, mx=(), dkim_observados=(), spf_politica=None),
        resultado(estado_dns="SERVFAIL"),
        resultado(spf="v=spf1 +all", spf_politica="pass", spf_registros=2),
    ):
        for h in hallazgos(r):
            assert h.evidencia


def test_ningun_hallazgo_afirma_que_el_dominio_es_seguro():
    prohibidas = ("es seguro", "está seguro", "garantiza", "inmune", "protegido del todo")
    for r in (resultado(), resultado(dkim_observados=()), resultado(estado_dns="SERVFAIL")):
        for h in hallazgos(r):
            texto = f"{h.titulo} {h.detalle} {h.recomendacion}".lower()
            for frase in prohibidas:
                assert frase not in texto


def test_un_escaneo_no_puede_empezar_fuera_del_alcance(monkeypatch, tmp_path):
    """El orden importa: el alcance se valida ANTES de buscar dig y antes de
    cualquier consulta DNS."""
    from pqd.alcance import Alcance, ControlDeAlcance, ViolacionDeAlcance
    from pqd.auditoria import Auditoria
    from pqd.escaneres import correo as mod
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

    monkeypatch.setattr(mod, "version_dig", no_debe_llamarse)
    with pytest.raises(ViolacionDeAlcance):
        mod.revisar("ajeno.com", ctl, alm, hoy=date(2026, 6, 1))


def test_los_nombres_consultados_se_derivan_del_nombre_ya_validado(monkeypatch, tmp_path):
    """`_dmarc.x` y `sel._domainkey.x` llevan guion bajo, que `normalizar`
    rechaza. Se construyen desde el nombre que ya pasó el control, nunca
    desde la entrada cruda, para que no haya forma de consultar un nombre
    que el alcance no autorizó."""
    from pqd.alcance import Alcance, ControlDeAlcance
    from pqd.auditoria import Auditoria
    from pqd.escaneres import correo as mod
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

    consultados = []

    class ProcesoFalso:
        stdout = ";; ->>HEADER<<- status: NOERROR\n"
        stderr = ""
        returncode = 0

    def correr_falso(argumentos, **k):
        consultados.append(argumentos[-1])
        return ProcesoFalso()

    monkeypatch.setattr(mod, "version_dig", lambda b="dig": ("/falso/dig", "DiG 9.99"))
    monkeypatch.setattr(mod.subprocess, "run", correr_falso)

    # Mayúsculas y punto final: el nombre normalizado es el que debe usarse.
    mod.revisar("AUTORIZADO.COM.", ctl, alm, selectores=("google",), hoy=date(2026, 6, 1))

    assert consultados == [
        "autorizado.com",
        "autorizado.com",
        "_dmarc.autorizado.com",
        "google._domainkey.autorizado.com",
    ]
    assert all(n.endswith("autorizado.com") for n in consultados)


# --- regresiones encontradas consultando DNS real ------------------------
#
# Las tres salieron de correr el escáner contra dominios públicos, no de
# imaginar casos. Las tres eran la misma clase de error: tomar una
# declaración deliberada del dominio por una ausencia o una debilidad.


def test_una_llave_dkim_revocada_no_es_una_llave_publicada():
    """example.com responde `"v=DKIM1; p="` para CUALQUIER selector. El
    escáner informaba catorce llaves publicadas donde no hay ninguna.

    `p=` vacío es RFC 6376: la llave está revocada, o sea el dominio declara
    que no firma. Es lo contrario de lo que se informaba."""
    assert dkim_estado(("v=DKIM1; p=",)) == "revocada"
    assert dkim_estado(("v=DKIM1; k=rsa; p=",)) == "revocada"
    assert dkim_estado(("v=DKIM1; k=rsa; p=MIIBIjANBg",)) == "llave"
    assert dkim_estado(()) == "ninguno"
    assert dkim_estado(("docusign=abc",)) == "ninguno"


def test_una_llave_revocada_entre_varias_no_tapa_una_llave_real():
    """Si un selector responde con dos TXT y uno trae llave, hay llave."""
    assert dkim_estado(("v=DKIM1; p=", "v=DKIM1; p=MIIBIjANBg")) == "llave"


def test_el_hallazgo_de_llave_revocada_no_la_presenta_como_carencia():
    h = next(
        h
        for h in hallazgos(resultado(dkim_observados=(), dkim_revocados=("google",)))
        if h.clave == "dkim_revocado"
    )
    assert h.severidad == "informativo"
    assert "deliberada" in h.detalle
    assert "Ninguna acción" in h.recomendacion


def test_una_llave_revocada_no_dispara_el_hallazgo_de_no_observado():
    """Son estados distintos: uno es "no sabemos", el otro es una
    declaración explícita. Informar los dos sería contradictorio."""
    cs = claves(resultado(dkim_observados=(), dkim_revocados=("google", "s1")))
    assert "dkim_revocado" in cs
    assert "dkim_no_observado" not in cs


def test_un_spf_con_redirect_no_se_informa_como_sin_cierre():
    """iana.org publica `v=spf1 redirect=icann.org`, que está bien formado.
    El escáner lo informaba como medio, "no declara qué hacer"."""
    assert _politica_spf("v=spf1 redirect=icann.org") == "redirect"
    cs = claves(
        resultado(
            spf="v=spf1 redirect=icann.org",
            spf_politica="redirect",
            spf_redirect="icann.org",
        )
    )
    assert "spf_sin_cierre" not in cs
    assert "spf_delegado" in cs


def test_un_all_explicito_le_gana_al_redirect():
    """El RFC 7208 §6.1 ignora `redirect` cuando hay un mecanismo `all`."""
    assert _politica_spf("v=spf1 redirect=otro.com -all") == "fail"
    assert _politica_spf("v=spf1 include:a.com redirect=otro.com ~all") == "softfail"


def test_lee_el_destino_del_redirect():
    assert destino_redirect("v=spf1 redirect=icann.org") == "icann.org"
    assert destino_redirect("v=spf1 redirect=ICANN.ORG.") == "icann.org"
    assert destino_redirect("v=spf1 -all") is None


def test_el_hallazgo_de_redirect_no_consulta_el_dominio_apuntado():
    """Salirse del alcance autorizado no es negociable, ni siquiera por una
    consulta DNS. El hallazgo tiene que decir que no se consultó."""
    h = next(
        h
        for h in hallazgos(
            resultado(
                spf="v=spf1 redirect=icann.org",
                spf_politica="redirect",
                spf_redirect="icann.org",
            )
        )
        if h.clave == "spf_delegado"
    )
    assert "no se consultó" in h.detalle.lower()
    assert "autorizaci" in h.detalle.lower()


def test_un_mx_nulo_no_es_un_servidor_de_correo():
    """example.com publica `MX 0 .`, el MX nulo del RFC 7505. El escáner lo
    leía como el destino "" y concluía que el dominio recibe correo."""
    r = resultado(mx=(), mx_nulo=True)
    assert not r.recibe_correo
    assert "" not in r.mx


def test_un_dominio_con_mx_nulo_y_todo_cerrado_se_informa_como_correcto():
    """El mejor estado posible de un dominio sin uso de correo. Presentarlo
    como carencia sería el peor error de lectura del informe."""
    r = resultado(mx=(), mx_nulo=True)
    cs = claves(r)
    assert "correo_cerrado_explicitamente" in cs
    assert "dominio_sin_correo_desprotegido" not in cs
    h = next(h for h in hallazgos(r) if h.clave == "correo_cerrado_explicitamente")
    assert h.severidad == "informativo"
    assert "Ninguna acción" in h.recomendacion


def test_un_mx_nulo_sin_spf_ni_dmarc_si_es_un_hallazgo():
    """El MX nulo solo cierra la recepción. Sin SPF ni DMARC el dominio
    todavía se puede usar como remitente falso."""
    cs = claves(
        resultado(
            mx=(),
            mx_nulo=True,
            spf=None,
            spf_politica=None,
            spf_registros=0,
            dmarc=None,
            dmarc_politica=None,
            dmarc_rua=False,
        )
    )
    assert "correo_cerrado_explicitamente" not in cs
    assert "dominio_sin_correo_desprotegido" in cs


def test_cerrado_contra_suplantacion_exige_las_dos_cosas():
    assert resultado(mx=(), mx_nulo=True).cerrado_contra_suplantacion
    assert not resultado(spf_politica="softfail").cerrado_contra_suplantacion
    assert not resultado(dmarc_politica="none").cerrado_contra_suplantacion


def test_varios_mx_con_uno_nulo_no_se_toma_como_nulo():
    """El MX nulo solo tiene sentido si es el único registro. Mezclado con
    servidores reales es una configuración rota, no una declaración."""
    from pqd.escaneres.correo import _MX
    from pqd.escaneres.correo import _seccion_respuesta as _sr

    respuesta = (
        ";; ANSWER SECTION:\n"
        "x.com.\t300\tIN\tMX\t0 .\n"
        "x.com.\t300\tIN\tMX\t10 mx1.x.com.\n\n;; Query time: 1 msec\n"
    )
    destinos = tuple(d for _, d in _MX.findall(_sr(respuesta)))
    assert destinos != (".",)


# --- la herramienta y los tiempos de espera ------------------------------


def test_sin_dig_no_se_puede_consultar_nada(monkeypatch):
    from pqd.escaneres import correo as mod

    monkeypatch.setattr(mod.shutil, "which", lambda b: None)
    with pytest.raises(mod.DigNoDisponible):
        mod.version_dig("dig")


def test_lee_la_version_de_dig_del_error_estandar(monkeypatch):
    """dig escribe su versión en stderr, no en stdout."""
    from pqd.escaneres import correo as mod

    class P:
        stdout = ""
        stderr = "DiG 9.10.6\n"

    monkeypatch.setattr(mod.shutil, "which", lambda b: "/usr/bin/dig")
    monkeypatch.setattr(mod.subprocess, "run", lambda *a, **k: P())
    assert mod.version_dig("dig") == ("/usr/bin/dig", "DiG 9.10.6")


def test_si_dig_no_informa_version_no_se_queda_sin_evidencia(monkeypatch):
    """La evidencia exige registrar con qué versión se midió; si dig no la
    dice, se guarda una constancia de eso en vez de una cadena vacía."""
    from pqd.escaneres import correo as mod

    class P:
        stdout = ""
        stderr = ""

    monkeypatch.setattr(mod.shutil, "which", lambda b: "/usr/bin/dig")
    monkeypatch.setattr(mod.subprocess, "run", lambda *a, **k: P())
    _, version = mod.version_dig("dig")
    assert version


def _escaner_falso(monkeypatch, respuestas, *, agotar=()):
    """Arma un `revisar` que no toca la red.

    `respuestas` mapea el nombre consultado a la salida de dig. `agotar` son
    los nombres cuya consulta simula un tiempo de espera agotado.
    """
    from pqd.escaneres import correo as mod

    monkeypatch.setattr(mod, "version_dig", lambda b="dig": ("/falso/dig", "DiG 9.99"))

    def correr(argumentos, **k):
        nombre = argumentos[-1]
        if nombre in agotar:
            raise mod.subprocess.TimeoutExpired(argumentos, mod.ESPERA)

        class P:
            stdout = respuestas.get(nombre, ";; ->>HEADER<<- status: NOERROR\n")
            stderr = ""
            returncode = 0

        return P()

    monkeypatch.setattr(mod.subprocess, "run", correr)
    return mod


def _entorno(tmp_path):
    from pqd.alcance import Alcance, ControlDeAlcance
    from pqd.auditoria import Auditoria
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
    return ControlDeAlcance(alcance, aud), AlmacenDeEvidencia(tmp_path / "ev", aud)


def _respuesta(valores, estado="NOERROR"):
    cuerpo = "".join(f'x.\t300\tIN\tTXT\t"{v}"\n' for v in valores)
    cabeza = f";; ->>HEADER<<- opcode: QUERY, status: {estado}, id: 1\n\n"
    if not cuerpo:
        return cabeza
    return cabeza + ";; ANSWER SECTION:\n" + cuerpo + "\n;; Query time: 1 msec\n"


def test_un_tiempo_de_espera_agotado_no_se_lee_como_ausencia(monkeypatch, tmp_path):
    """El principio 2 del módulo, de punta a punta: sin respuesta DNS no se
    afirma que falte un registro."""
    ctl, alm = _entorno(tmp_path)
    mod = _escaner_falso(monkeypatch, {}, agotar=("autorizado.com",))
    r = mod.revisar("autorizado.com", ctl, alm, selectores=("google",), hoy=date(2026, 6, 1))

    assert r.estado_dns == "SIN_RESPUESTA"
    assert not r.dns_responde
    cs = {h.clave for h in mod.hallazgos(r)}
    assert cs == {"dns_sin_respuesta_util"}
    assert not any("ausente" in c for c in cs)


def test_un_selector_que_no_responde_no_se_cuenta_ni_como_llave_ni_como_revocado(
    monkeypatch, tmp_path
):
    ctl, alm = _entorno(tmp_path)
    mod = _escaner_falso(
        monkeypatch,
        {"autorizado.com": _respuesta(["v=spf1 -all"])},
        agotar=("google._domainkey.autorizado.com",),
    )
    r = mod.revisar("autorizado.com", ctl, alm, selectores=("google",), hoy=date(2026, 6, 1))
    assert r.dkim_observados == ()
    assert r.dkim_revocados == ()


def test_un_tiempo_agotado_queda_registrado_en_la_evidencia(monkeypatch, tmp_path):
    """Sin esto el informe tendría un hallazgo cuya evidencia no muestra por
    qué no se pudo concluir."""
    ctl, alm = _entorno(tmp_path)
    mod = _escaner_falso(monkeypatch, {}, agotar=("autorizado.com",))
    r = mod.revisar("autorizado.com", ctl, alm, selectores=("google",), hoy=date(2026, 6, 1))
    assert alm.verificar(r.evidencia_spf)
    ev = alm.leer(r.evidencia_spf)
    assert "sin respuesta" in ev.error
    assert ev.codigo_salida == 124
    assert ev.salida == ""


def test_distingue_llave_de_revocada_al_recorrer_los_selectores(monkeypatch, tmp_path):
    ctl, alm = _entorno(tmp_path)
    mod = _escaner_falso(
        monkeypatch,
        {
            "autorizado.com": _respuesta(["v=spf1 -all"]),
            "google._domainkey.autorizado.com": _respuesta(["v=DKIM1; p=MIIBIjAN"]),
            "s1._domainkey.autorizado.com": _respuesta(["v=DKIM1; p="]),
        },
    )
    r = mod.revisar(
        "autorizado.com", ctl, alm, selectores=("google", "s1", "k1"), hoy=date(2026, 6, 1)
    )
    assert r.dkim_observados == ("google",)
    assert r.dkim_revocados == ("s1",)


def test_lee_el_mx_nulo_de_la_respuesta_real(monkeypatch, tmp_path):
    ctl, alm = _entorno(tmp_path)
    mx = (
        ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n\n"
        ";; ANSWER SECTION:\n"
        "autorizado.com.\t300\tIN\tMX\t0 .\n\n;; Query time: 1 msec\n"
    )
    mod = _escaner_falso(
        monkeypatch,
        {"autorizado.com": mx},
    )
    r = mod.revisar("autorizado.com", ctl, alm, selectores=("google",), hoy=date(2026, 6, 1))
    assert r.mx_nulo
    assert r.mx == ()
    assert not r.recibe_correo


def test_un_spf_neutral_se_informa_como_que_no_pide_nada():
    h = next(
        h
        for h in hallazgos(resultado(spf="v=spf1 ?all", spf_politica="neutral"))
        if h.clave == "spf_neutral"
    )
    assert h.severidad == "medio"
    assert "neutro" in h.detalle
