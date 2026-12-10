"""Reconocimiento de autenticación de correo: SPF, DKIM y DMARC.

Solo lectura: consultas DNS con `dig`, la misma información pública que
consulta cualquier servidor de correo al recibir un mensaje. No se envía
correo, no se prueba ningún relay, no se toca nada del cliente.

Dos decisiones de diseño que no son obvias y que determinan qué puede
afirmar el informe:

1. **DKIM no se puede probar ausente desde afuera.** Un registro DKIM vive
   en `<selector>._domainkey.<dominio>`, y el selector lo elige quien firma.
   No existe forma de enumerar selectores por DNS. Este módulo prueba una
   lista de selectores conocidos, y cuando ninguno responde **no concluye que
   no haya DKIM**: informa que no se observó. Decir "su dominio no tiene
   DKIM" cuando sí lo tiene bajo un selector propio es el mismo error que
   clasificar `<NULL>` como intercambio clásico en el escáner TLS.

2. **Un fallo de DNS no es una ausencia.** NXDOMAIN, SERVFAIL o un tiempo de
   espera agotado no autorizan a afirmar que falta un registro. Sin respuesta
   del DNS, este módulo no afirma nada sobre la configuración.

El alcance se valida sobre el dominio autorizado, y los nombres
`_dmarc.<dominio>` y `<selector>._domainkey.<dominio>` se construyen a partir
del nombre que ya pasó la validación, nunca de la entrada cruda. No son
objetivos aparte: son registros del dominio autorizado, y además llevan
guion bajo, que `normalizar` rechaza por no ser un nombre de host.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass
from datetime import date

from ..alcance import ControlDeAlcance
from ..evidencia import AlmacenDeEvidencia, Hallazgo

ESPERA = 15

# Selectores DKIM de proveedores de correo frecuentes. La lista no pretende
# ser completa: no puede serlo, y por eso no observar ninguno no es una
# ausencia. Ver la nota 1 del encabezado.
SELECTORES = (
    "google",          # Google Workspace
    "selector1",       # Microsoft 365
    "selector2",       # Microsoft 365
    "s1",              # SendGrid y varios
    "s2",
    "k1",              # Mailchimp / Mandrill
    "dkim",
    "default",
    "mail",
    "smtp",
    "zoho",
    "protonmail",
    "mxvault",         # MXroute
    "everlytickey1",   # Everlytic
)

# Mecanismos de SPF que cuestan una consulta DNS. El RFC 7208 limita a diez;
# pasarse convierte el SPF en un error permanente y deja de proteger.
_MECANISMOS_CON_CONSULTA = ("include:", "a:", "mx:", "ptr:", "exists:", "redirect=")
LIMITE_CONSULTAS_SPF = 10

_ESTADO = re.compile(r"status:\s*([A-Z]+)", re.I)
_CADENA = re.compile(r'"([^"]*)"')
_MX = re.compile(r"^\S+\s+\d+\s+IN\s+MX\s+(\d+)\s+(\S+)", re.I | re.M)
_REDIRECT = re.compile(r"(?:^|\s)redirect=(\S+)", re.I)

# status: NOERROR con la sección de respuesta vacía es una ausencia legítima;
# cualquier otro estado, o ninguna respuesta, no permite concluir nada.
ESTADOS_CONCLUYENTES = {"NOERROR", "NXDOMAIN"}


class DigNoDisponible(RuntimeError):
    """No se encontró `dig`; sin él no hay forma de consultar el DNS."""


@dataclass(frozen=True)
class ResultadoCorreo:
    objetivo: str
    estado_dns: str
    mx: tuple[str, ...]
    mx_nulo: bool
    spf: str | None
    spf_registros: int
    spf_politica: str | None
    spf_consultas: int
    spf_redirect: str | None
    dmarc: str | None
    dmarc_politica: str | None
    dmarc_pct: int | None
    dmarc_rua: bool
    dkim_observados: tuple[str, ...]
    dkim_revocados: tuple[str, ...]
    dkim_probados: tuple[str, ...]
    evidencia_mx: str
    evidencia_spf: str
    evidencia_dmarc: str
    evidencia_dkim: str

    @property
    def dns_responde(self) -> bool:
        return self.estado_dns in ESTADOS_CONCLUYENTES

    @property
    def recibe_correo(self) -> bool:
        """Un MX nulo (RFC 7505) declara que el dominio no acepta correo.

        `MX 0 .` no es un servidor: es la forma normalizada de decir "aquí no
        llega correo". Contarlo como un destino hacía que el dominio pareciera
        activo. Observado en example.com.
        """
        return bool(self.mx) and not self.mx_nulo

    @property
    def cerrado_contra_suplantacion(self) -> bool:
        """El dominio declara que no envía correo y pide rechazar lo que lo use."""
        return self.spf_politica == "fail" and self.dmarc_politica == "reject"


def version_dig(binario: str = "dig") -> tuple[str, str]:
    ruta = shutil.which(binario)
    if not ruta:
        raise DigNoDisponible(f"no se encontró el binario {binario!r}")
    proc = subprocess.run([ruta, "-v"], capture_output=True, text=True, timeout=ESPERA)
    # dig escribe su versión en el error estándar.
    texto = (proc.stderr or proc.stdout).strip().splitlines()
    return ruta, texto[0] if texto else "dig (versión no informada)"


def _seccion_respuesta(salida: str) -> str:
    """Devuelve solo la sección de respuesta, para no leer registros ajenos."""
    inicio = salida.find(";; ANSWER SECTION:")
    if inicio < 0:
        return ""
    resto = salida[inicio + len(";; ANSWER SECTION:"):]
    fin = resto.find(";;")
    return resto if fin < 0 else resto[:fin]


def _cadenas_txt(respuesta: str) -> tuple[str, ...]:
    """Une las cadenas de cada registro TXT.

    El DNS parte un TXT largo en trozos de 255 caracteres que se muestran
    como cadenas separadas en la misma línea. Hay que unirlas sin separador:
    partir mal un SPF largo haría leer un mecanismo cortado.
    """
    valores = []
    for linea in respuesta.splitlines():
        if not re.search(r"\sIN\s+TXT\s", linea, re.I):
            continue
        if trozos := _CADENA.findall(linea):
            valores.append("".join(trozos))
    return tuple(valores)


def _consultar(
    ruta: str,
    version: str,
    nombre: str,
    tipo: str,
    almacen: AlmacenDeEvidencia,
) -> tuple[str, str, str]:
    """Una consulta DNS. Devuelve (estado, salida cruda, id de evidencia)."""
    argumentos = [ruta, "+time=5", "+tries=2", tipo, nombre]
    try:
        proc = subprocess.run(
            argumentos, capture_output=True, text=True, timeout=ESPERA
        )
        salida, error, codigo = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired:
        salida, error, codigo = "", f"sin respuesta en {ESPERA}s", 124

    ev = almacen.guardar(
        herramienta="dig",
        version_herramienta=version,
        argumentos=tuple(argumentos[1:]),
        objetivo=nombre,
        codigo_salida=codigo,
        salida=salida,
        error=error,
    )
    estado = m[1].upper() if (m := _ESTADO.search(salida)) else "SIN_RESPUESTA"
    return estado, salida, ev.identificador


def _politica_spf(registro: str) -> str | None:
    """Qué pide el dominio que se haga con el correo no autorizado.

    Devuelve "redirect" cuando el registro delega su política en otro
    dominio. Un registro con `redirect=` y sin `all` está bien formado y su
    política efectiva es la del dominio apuntado; informarlo como "no declara
    nada" era un falso positivo. Observado en iana.org, que publica
    `v=spf1 redirect=icann.org`.
    """
    # Se recorre al revés: en SPF gana el último mecanismo que casa, y `all`
    # casa siempre, así que el `all` efectivo es el último que aparece.
    for trozo in reversed(registro.split()):
        t = trozo.strip().lower()
        if t in ("all", "+all"):
            return "pass"
        if t == "-all":
            return "fail"
        if t == "~all":
            return "softfail"
        if t == "?all":
            return "neutral"
    # El RFC 7208 §6.1 ignora `redirect` si hay un `all`, así que esto solo
    # se consulta cuando ningún `all` apareció.
    if _REDIRECT.search(registro):
        return "redirect"
    return None


def destino_redirect(registro: str) -> str | None:
    """El dominio al que un SPF delega su política, si lo hay."""
    return m[1].rstrip(".").lower() if (m := _REDIRECT.search(registro)) else None


def dkim_estado(valores: tuple[str, ...]) -> str:
    """Clasifica lo que respondió un selector: llave, revocada o ninguno.

    El RFC 6376 le da a `p=` con valor vacío un significado propio y
    explícito: la llave está **revocada**. Un dominio que publica
    `v=DKIM1; p=` declara que no firma su correo, una postura deliberada y
    más fuerte que no publicar nada.

    Tomar eso por una llave publicada fue un falso positivo real:
    example.com responde `"v=DKIM1; p="` para cualquier selector, y el
    escáner informaba catorce llaves que no existen.
    """
    estado = "ninguno"
    for valor in valores:
        etiquetas = {}
        for parte in valor.split(";"):
            if "=" in parte:
                clave, _, v = parte.partition("=")
                etiquetas[clave.strip().lower()] = v.strip()
        if "p" not in etiquetas and not valor.lower().startswith("v=dkim1"):
            continue
        if etiquetas.get("p"):
            return "llave"
        estado = "revocada"
    return estado


def _consultas_spf(registro: str) -> int:
    """Cota inferior de consultas DNS que exige el registro.

    Solo cuenta el primer nivel. No sigue los `include`, así que el número
    real puede ser mayor; por eso solo se informa cuando esta cota ya pasa
    el límite, caso en que la violación es segura.
    """
    bajo = registro.lower()
    return sum(
        1
        for trozo in bajo.split()
        if trozo.lstrip("+-~?").startswith(_MECANISMOS_CON_CONSULTA)
    )


def _analizar_dmarc(registro: str) -> tuple[str | None, int | None, bool]:
    etiquetas = {}
    for parte in registro.split(";"):
        if "=" in parte:
            clave, _, valor = parte.partition("=")
            etiquetas[clave.strip().lower()] = valor.strip()
    politica = etiquetas.get("p", "").lower() or None
    pct = None
    if (crudo := etiquetas.get("pct")) and crudo.isdigit():
        pct = int(crudo)
    return politica, pct, bool(etiquetas.get("rua"))


def revisar(
    objetivo: str,
    control: ControlDeAlcance,
    almacen: AlmacenDeEvidencia,
    *,
    selectores: tuple[str, ...] = SELECTORES,
    binario: str = "dig",
    hoy: date | None = None,
) -> ResultadoCorreo:
    """Revisa un dominio autorizado. El alcance se valida antes de consultar."""
    nombre = control.exigir(objetivo, hoy=hoy)
    ruta, version = version_dig(binario)

    estado_mx, salida_mx, ev_mx = _consultar(ruta, version, nombre, "MX", almacen)
    destinos = tuple(
        destino for _, destino in _MX.findall(_seccion_respuesta(salida_mx))
    )
    # `MX 0 .` es el MX nulo del RFC 7505: no es un servidor de correo, es la
    # declaración de que el dominio no acepta correo.
    mx_nulo = destinos == (".",)
    mx = tuple(d.rstrip(".") for d in destinos if d != ".")

    estado_spf, salida_spf, ev_spf = _consultar(ruta, version, nombre, "TXT", almacen)
    registros_spf = [
        v
        for v in _cadenas_txt(_seccion_respuesta(salida_spf))
        if v.lower().startswith("v=spf1")
    ]
    spf = registros_spf[0] if registros_spf else None

    estado_dmarc, salida_dmarc, ev_dmarc = _consultar(
        ruta, version, f"_dmarc.{nombre}", "TXT", almacen
    )
    registros_dmarc = [
        v
        for v in _cadenas_txt(_seccion_respuesta(salida_dmarc))
        if v.lower().startswith("v=dmarc1")
    ]
    dmarc = registros_dmarc[0] if registros_dmarc else None

    # Los selectores se prueban en una sola evidencia: la afirmación que hay
    # que respaldar es "ninguno de estos nombres respondió", y eso exige ver
    # todas las consultas juntas, no una por archivo.
    observados: list[str] = []
    revocados: list[str] = []
    piezas: list[str] = []
    argumentos: list[str] = []
    for selector in selectores:
        consultado = f"{selector}._domainkey.{nombre}"
        argumentos.append(consultado)
        try:
            proc = subprocess.run(
                [ruta, "+time=5", "+tries=2", "TXT", consultado],
                capture_output=True,
                text=True,
                timeout=ESPERA,
            )
            texto = proc.stdout
        except subprocess.TimeoutExpired:
            texto = f";; sin respuesta en {ESPERA}s\n"
        piezas.append(f"===== {consultado} =====\n{texto}")
        estado = dkim_estado(_cadenas_txt(_seccion_respuesta(texto)))
        if estado == "llave":
            observados.append(selector)
        elif estado == "revocada":
            revocados.append(selector)

    ev_dkim = almacen.guardar(
        herramienta="dig",
        version_herramienta=version,
        argumentos=tuple(argumentos),
        objetivo=f"_domainkey.{nombre}",
        codigo_salida=0,
        salida="\n".join(piezas),
        error="",
    )

    # El estado que importa para concluir es el de la consulta al dominio: si
    # esa no respondió, no se afirma nada de la configuración de correo.
    return ResultadoCorreo(
        objetivo=nombre,
        estado_dns=estado_spf,
        mx=mx,
        mx_nulo=mx_nulo,
        spf=spf,
        spf_registros=len(registros_spf),
        spf_politica=_politica_spf(spf) if spf else None,
        spf_consultas=_consultas_spf(spf) if spf else 0,
        spf_redirect=destino_redirect(spf) if spf else None,
        dmarc=dmarc,
        dmarc_politica=_analizar_dmarc(dmarc)[0] if dmarc else None,
        dmarc_pct=_analizar_dmarc(dmarc)[1] if dmarc else None,
        dmarc_rua=_analizar_dmarc(dmarc)[2] if dmarc else False,
        dkim_observados=tuple(observados),
        dkim_revocados=tuple(revocados),
        dkim_probados=tuple(selectores),
        evidencia_mx=ev_mx,
        evidencia_spf=ev_spf,
        evidencia_dmarc=ev_dmarc,
        evidencia_dkim=ev_dkim.identificador,
    )


def _hallazgos_spf(r: ResultadoCorreo) -> list[Hallazgo]:
    if r.spf is None:
        return [
            Hallazgo(
                clave="spf_ausente",
                objetivo=r.objetivo,
                titulo="El dominio no publica un registro SPF",
                severidad="medio",
                evidencia=r.evidencia_spf,
                detalle=(
                    "Sin SPF, cualquier servidor del mundo puede enviar correo "
                    "declarando este dominio como remitente, y el receptor no "
                    "tiene con qué desmentirlo."
                ),
                recomendacion=(
                    "Publicar un registro SPF que liste los servidores que "
                    "envían correo legítimo y termine en -all."
                ),
            )
        ]

    out: list[Hallazgo] = []

    if r.spf_registros > 1:
        out.append(
            Hallazgo(
                clave="spf_duplicado",
                objetivo=r.objetivo,
                titulo=f"El dominio publica {r.spf_registros} registros SPF",
                severidad="medio",
                evidencia=r.evidencia_spf,
                detalle=(
                    "El RFC 7208 exige exactamente uno. Con más de uno el "
                    "receptor debe tratar el SPF como error permanente, así "
                    "que en la práctica el dominio queda sin SPF."
                ),
                recomendacion="Unificar en un solo registro con todos los mecanismos.",
                datos={"registros": r.spf_registros},
            )
        )

    if r.spf_politica == "pass":
        out.append(
            Hallazgo(
                clave="spf_permite_a_cualquiera",
                objetivo=r.objetivo,
                titulo="El SPF termina en +all: autoriza a cualquier servidor",
                severidad="alto",
                evidencia=r.evidencia_spf,
                detalle=(
                    "Un SPF que termina en +all declara que todo internet está "
                    "autorizado a enviar correo por este dominio. Es peor que "
                    "no tener SPF, porque un receptor que valida SPF obtiene "
                    "un resultado favorable para un remitente falsificado."
                ),
                recomendacion="Reemplazar +all por -all y listar los emisores legítimos.",
                datos={"registro": r.spf},
            )
        )
    elif r.spf_politica == "redirect":
        # No se consulta el dominio apuntado: puede estar fuera del alcance
        # autorizado, y salirse del alcance no es negociable ni para una
        # consulta DNS.
        out.append(
            Hallazgo(
                clave="spf_delegado",
                objetivo=r.objetivo,
                titulo=f"El SPF delega su política en {r.spf_redirect}",
                severidad="informativo",
                evidencia=r.evidencia_spf,
                detalle=(
                    f"El registro usa `redirect={r.spf_redirect}`, que está "
                    "bien formado: la política efectiva es la que publique ese "
                    "dominio. No se consultó, porque no figura en la "
                    "autorización de esta revisión."
                ),
                recomendacion=(
                    f"Si {r.spf_redirect} es del mismo cliente, incluirlo en el "
                    "alcance para poder evaluar la política efectiva."
                ),
                datos={"registro": r.spf, "redirect": r.spf_redirect},
            )
        )
    elif r.spf_politica is None:
        out.append(
            Hallazgo(
                clave="spf_sin_cierre",
                objetivo=r.objetivo,
                titulo="El SPF no declara qué hacer con el correo no autorizado",
                severidad="medio",
                evidencia=r.evidencia_spf,
                detalle=(
                    "Al registro le falta un mecanismo `all` final, así que no "
                    "dice nada sobre los servidores que no figuran en la lista. "
                    "Cada receptor decide por su cuenta."
                ),
                recomendacion="Cerrar el registro con -all.",
                datos={"registro": r.spf},
            )
        )
    elif r.spf_politica == "neutral":
        out.append(
            Hallazgo(
                clave="spf_neutral",
                objetivo=r.objetivo,
                titulo="El SPF termina en ?all, que no pide ninguna acción",
                severidad="medio",
                evidencia=r.evidencia_spf,
                detalle=(
                    "`?all` es explícitamente neutro: publicar el registro no "
                    "cambia el tratamiento del correo falsificado."
                ),
                recomendacion="Pasar a -all cuando la lista de emisores esté confirmada.",
                datos={"registro": r.spf},
            )
        )
    elif r.spf_politica == "softfail":
        out.append(
            Hallazgo(
                clave="spf_suave",
                objetivo=r.objetivo,
                titulo="El SPF termina en ~all, no en -all",
                severidad="bajo",
                evidencia=r.evidencia_spf,
                detalle=(
                    "`~all` pide marcar como sospechoso, no rechazar. Es lo "
                    "habitual mientras se confirma la lista de emisores y no "
                    "es una falla; se informa como el paso que falta."
                ),
                recomendacion=(
                    "Revisar los informes DMARC y, si no aparecen emisores "
                    "legítimos fuera de la lista, pasar a -all."
                ),
                datos={"registro": r.spf},
            )
        )
    else:
        out.append(
            Hallazgo(
                clave="spf_estricto",
                objetivo=r.objetivo,
                titulo="El SPF termina en -all",
                severidad="informativo",
                evidencia=r.evidencia_spf,
                detalle="El dominio pide rechazar el correo de servidores no listados.",
                recomendacion="Mantener la lista al día cuando cambien los emisores.",
                datos={"registro": r.spf},
            )
        )

    if r.spf_consultas > LIMITE_CONSULTAS_SPF:
        out.append(
            Hallazgo(
                clave="spf_demasiadas_consultas",
                objetivo=r.objetivo,
                titulo=(
                    f"El SPF exige al menos {r.spf_consultas} consultas DNS, "
                    f"sobre el límite de {LIMITE_CONSULTAS_SPF}"
                ),
                severidad="medio",
                evidencia=r.evidencia_spf,
                detalle=(
                    "El RFC 7208 limita a diez los mecanismos que consultan "
                    "DNS. Pasado el límite el receptor debe tratar el SPF como "
                    "error permanente, de modo que el registro deja de "
                    "proteger aunque esté bien escrito. El conteo es una cota "
                    "inferior: solo cuenta el primer nivel, sin seguir los "
                    "`include`, así que el número real puede ser mayor."
                ),
                recomendacion=(
                    "Reducir los `include` o aplanar la lista de emisores en "
                    "direcciones IP."
                ),
                datos={"consultas_primer_nivel": r.spf_consultas},
            )
        )

    return out


def _hallazgos_dmarc(r: ResultadoCorreo) -> list[Hallazgo]:
    if r.dmarc is None:
        return [
            Hallazgo(
                clave="dmarc_ausente",
                objetivo=r.objetivo,
                titulo="El dominio no publica una política DMARC",
                severidad="medio",
                evidencia=r.evidencia_dmarc,
                detalle=(
                    "SPF y DKIM validan datos que el destinatario no ve. La "
                    "dirección que sí lee, la del campo De, solo queda "
                    "protegida con DMARC. Sin DMARC se puede falsificar el "
                    "remitente visible aunque el SPF sea estricto."
                ),
                recomendacion=(
                    "Publicar _dmarc con p=none y rua para empezar a recibir "
                    "informes, y endurecer a p=reject con los datos a la vista."
                ),
            )
        ]

    out: list[Hallazgo] = []
    politica = r.dmarc_politica

    if politica == "reject":
        out.append(
            Hallazgo(
                clave="dmarc_estricto",
                objetivo=r.objetivo,
                titulo="La política DMARC es p=reject",
                severidad="informativo",
                evidencia=r.evidencia_dmarc,
                detalle="El dominio pide rechazar el correo que no autentique.",
                recomendacion="Mantener y vigilar que no se relaje.",
                datos={"registro": r.dmarc},
            )
        )
    elif politica == "quarantine":
        out.append(
            Hallazgo(
                clave="dmarc_parcial",
                objetivo=r.objetivo,
                titulo="La política DMARC es p=quarantine, no p=reject",
                severidad="bajo",
                evidencia=r.evidencia_dmarc,
                detalle=(
                    "El correo falsificado llega a la bandeja de no deseados "
                    "en vez de rechazarse. Es el paso intermedio normal de un "
                    "despliegue."
                ),
                recomendacion="Pasar a p=reject cuando los informes no muestren falsos positivos.",
                datos={"registro": r.dmarc},
            )
        )
    else:
        out.append(
            Hallazgo(
                clave="dmarc_sin_accion",
                objetivo=r.objetivo,
                titulo=(
                    f"La política DMARC es p={politica or 'no declarada'}: "
                    "no bloquea nada"
                ),
                severidad="medio",
                evidencia=r.evidencia_dmarc,
                detalle=(
                    "`p=none` sirve para observar, no para proteger: pide que "
                    "no se tome ninguna acción contra el correo que falla la "
                    "autenticación. El registro existe, pero la suplantación "
                    "del remitente visible sigue siendo posible."
                    + (
                        ""
                        if r.dmarc_rua
                        else " Tampoco declara una dirección `rua`, así que no "
                        "se están recibiendo los informes que justifican "
                        "este modo."
                    )
                ),
                recomendacion=(
                    "Agregar rua y endurecer a p=reject"
                    if not r.dmarc_rua
                    else "Revisar los informes y endurecer a p=quarantine y luego p=reject"
                ),
                datos={"registro": r.dmarc, "informes": r.dmarc_rua},
            )
        )

    if r.dmarc_pct is not None and r.dmarc_pct < 100 and politica in ("reject", "quarantine"):
        out.append(
            Hallazgo(
                clave="dmarc_parcialmente_aplicado",
                objetivo=r.objetivo,
                titulo=f"La política DMARC solo se aplica al {r.dmarc_pct}% del correo",
                severidad="bajo",
                evidencia=r.evidencia_dmarc,
                detalle=(
                    f"`pct={r.dmarc_pct}` indica un despliegue gradual: el "
                    f"{100 - r.dmarc_pct}% restante se trata como si la "
                    "política fuera p=none."
                ),
                recomendacion="Subir a pct=100 cuando el despliegue esté confirmado.",
                datos={"pct": r.dmarc_pct},
            )
        )

    return out


def hallazgos(r: ResultadoCorreo) -> list[Hallazgo]:
    """Traduce el resultado a hallazgos, cada uno con su evidencia."""
    if not r.dns_responde:
        # Un fallo de DNS no es una ausencia de registros. Ver la nota 2 del
        # encabezado: sin respuesta, el informe no afirma nada.
        return [
            Hallazgo(
                clave="dns_sin_respuesta_util",
                objetivo=r.objetivo,
                titulo=f"La consulta DNS no dio una respuesta concluyente ({r.estado_dns})",
                severidad="informativo",
                evidencia=r.evidencia_spf,
                detalle=(
                    "No se afirma nada sobre SPF, DKIM ni DMARC de este "
                    "dominio: sin una respuesta DNS válida, la ausencia de un "
                    "registro no se distingue de un fallo de consulta."
                ),
                recomendacion="Repetir la consulta; si persiste, verificar a mano.",
                datos={"estado": r.estado_dns},
            )
        ]

    out = _hallazgos_spf(r) + _hallazgos_dmarc(r)

    if r.dkim_observados:
        out.append(
            Hallazgo(
                clave="dkim_observado",
                objetivo=r.objetivo,
                titulo=(
                    "Se observó al menos una llave DKIM publicada "
                    f"({', '.join(r.dkim_observados)})"
                ),
                severidad="informativo",
                evidencia=r.evidencia_dkim,
                detalle=(
                    "El dominio firma su correo con DKIM bajo los selectores "
                    "indicados. No se evalúa la longitud de la llave ni su "
                    "rotación: eso requiere acceso al emisor."
                ),
                recomendacion="Confirmar con el cliente que la lista de selectores esté completa.",
                datos={"selectores": list(r.dkim_observados)},
            )
        )
    elif r.dkim_revocados:
        out.append(
            Hallazgo(
                clave="dkim_revocado",
                objetivo=r.objetivo,
                titulo="El dominio publica una llave DKIM revocada",
                severidad="informativo",
                evidencia=r.evidencia_dkim,
                detalle=(
                    "Los selectores consultados responden con `p=` vacío, que "
                    "en el RFC 6376 significa que la llave está revocada. No "
                    "es una ausencia por descuido: es la declaración "
                    "deliberada de que este dominio no firma correo, y es más "
                    "fuerte que no publicar nada."
                ),
                recomendacion=(
                    "Ninguna acción si el dominio no debe enviar correo. Es la "
                    "configuración correcta para un dominio sin uso de correo."
                ),
                datos={"selectores": list(r.dkim_revocados)},
            )
        )
    else:
        out.append(
            Hallazgo(
                clave="dkim_no_observado",
                objetivo=r.objetivo,
                titulo="No se observó DKIM en los selectores conocidos probados",
                severidad="informativo",
                evidencia=r.evidencia_dkim,
                detalle=(
                    "Esto no significa que el dominio no use DKIM. Un registro "
                    "DKIM vive bajo un selector que elige quien firma, y no "
                    f"existe forma de enumerarlos por DNS. Se probaron "
                    f"{len(r.dkim_probados)} selectores de proveedores "
                    "frecuentes y ninguno respondió; un selector propio no "
                    "aparecería en esa lista."
                ),
                recomendacion=(
                    "Pedir al cliente los selectores que usa, o leer la "
                    "cabecera DKIM-Signature de un correo legítimo del "
                    "dominio, antes de concluir algo sobre DKIM."
                ),
                datos={"selectores_probados": list(r.dkim_probados)},
            )
        )

    if r.mx_nulo and r.cerrado_contra_suplantacion:
        # Hay que decirlo explícitamente: este es el mejor estado posible
        # para un dominio sin uso de correo, y presentarlo como una carencia
        # sería el peor error de lectura del informe.
        out.append(
            Hallazgo(
                clave="correo_cerrado_explicitamente",
                objetivo=r.objetivo,
                titulo="El dominio declara formalmente que no usa correo",
                severidad="informativo",
                evidencia=r.evidencia_mx,
                detalle=(
                    "Publica un MX nulo (`MX 0 .`, RFC 7505) para declarar que "
                    "no recibe correo, un SPF que termina en -all y una "
                    "política DMARC p=reject. Es la configuración recomendada "
                    "para un dominio que no envía ni recibe correo, y no deja "
                    "margen para suplantarlo."
                ),
                recomendacion="Ninguna acción. Mantener la configuración.",
                datos={"mx_nulo": True},
            )
        )
    # Un dominio sin MX igual puede usarse para falsificar al remitente: el
    # campo De no necesita que el dominio reciba correo. La recomendación sí
    # cambia, porque aquí no hay emisores legítimos que romper.
    elif not r.recibe_correo and (r.spf is None or r.dmarc is None):
        out.append(
            Hallazgo(
                clave="dominio_sin_correo_desprotegido",
                objetivo=r.objetivo,
                titulo="El dominio no recibe correo y no está cerrado contra suplantación",
                severidad="medio",
                evidencia=r.evidencia_mx,
                detalle=(
                    "No hay registros MX, así que el dominio no recibe correo, "
                    "pero sí puede aparecer como remitente en un mensaje "
                    "falsificado. Un dominio sin uso de correo es el caso más "
                    "fácil de cerrar, porque no hay envíos legítimos que "
                    "arriesgar."
                ),
                recomendacion=(
                    'Publicar "v=spf1 -all" y una política DMARC p=reject para '
                    "declarar que este dominio no envía correo."
                ),
                datos={"mx": list(r.mx), "spf": r.spf, "dmarc": r.dmarc},
            )
        )

    return out
