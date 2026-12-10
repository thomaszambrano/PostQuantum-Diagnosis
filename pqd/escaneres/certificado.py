"""Reconocimiento de certificados: vigencia, cadena y algoritmo.

Solo lectura: un saludo TLS por objetivo y después análisis local de los
certificados que el servidor ya entregó en ese saludo. Ningún análisis
vuelve a la red.

El doc 04 nombra el vencimiento cercano como una de las alertas que
justifican la vigilancia mensual, y el doc 00 cuenta la reducción de la vida
de los certificados como parte del detonante de mercado. Por eso los umbrales
de aviso son cortos: con certificados de 47 días, avisar a 30 días no deja
margen para actuar.

Cuatro cosas que este módulo se niega a afirmar:

1. **"La cadena es inválida" cuando lo que pasó es que no se pudo
   verificar.** El resultado de verificación de openssl depende del almacén
   de confianza de la máquina que corre la revisión, que no es el de los
   navegadores del cliente. Un código distinto de cero se informa como lo
   que es: la máquina del operador no pudo construir la cadena.
2. **Una fecha que no se pudo leer como un vencimiento.** Si el certificado
   no entrega notAfter legible, no hay días restantes que calcular y no se
   dice nada de la vigencia.
3. **Que el certificado no cubre el nombre, sin haber leído las SAN.** Si no
   se pudo extraer la lista de nombres, no se afirma que falte el nombre.
4. **Que la cadena verificó, cuando no llegó ningún certificado.** openssl
   cierra con `Verify return code: 0 (ok)` incluso en un saludo que se cortó
   antes de entregar la hoja. Sin certificado no hay verificación que
   informar.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass
from datetime import date, datetime

from ..alcance import ControlDeAlcance
from ..evidencia import AlmacenDeEvidencia, Hallazgo

ESPERA = 20

# Umbrales en días. Cortos a propósito: el mercado va hacia certificados de
# 47 días, y con esa vida un aviso a 30 días llega tarde.
DIAS_CRITICO = 7
DIAS_AVISO = 21

# Hashes que ya no sirven para firmar un certificado.
HASHES_ROTOS = ("md5", "sha1")
# Tamaño mínimo de llave RSA. Por debajo, la firma es rompible hoy, sin
# necesidad de un computador cuántico.
RSA_MINIMO = 2048

_PEM = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)
_VERIFICACION = re.compile(r"Verify return code:\s*(\d+)\s*\(([^)]*)\)", re.I)
_CAMPO = re.compile(r"^(subject|issuer|notBefore|notAfter)=(.*)$", re.I | re.M)
_FIRMA = re.compile(r"Signature Algorithm:\s*(\S+)", re.I)
_LLAVE = re.compile(r"Public-Key:\s*\((\d+)\s*bit\)", re.I)
_TIPO_LLAVE = re.compile(r"Public Key Algorithm:\s*(\S+)", re.I)
_SAN = re.compile(r"X509v3 Subject Alternative Name:\s*\n\s*(.+)", re.I)
_CN = re.compile(r"CN\s*=\s*([^,/]+)")
_SIN_CERTIFICADO = re.compile(r"no peer certificate available", re.I)

# Códigos de verificación de openssl que no son "la cadena está mal" sino
# "esta máquina no pudo completarla": falta un intermedio o el ancla no está
# en su almacén de confianza. Ver la nota 1 del encabezado.
CODIGOS_CADENA_INCOMPLETA = {2, 20, 21}

# Solo el 18. El 19 es "self signed certificate in certificate chain", que
# describe la raíz de la cadena, no la hoja: lo dispara cualquier servidor
# cuya ancla no esté en el almacén de confianza de esta máquina, incluida una
# CA interna legítima. Decir "el certificado es autofirmado" por un 19 es
# falso. Observado contra untrusted-root.badssl.com, cuya hoja es
# `CN=*.badssl.com` emitida por otra entidad.
CODIGOS_AUTOFIRMADO = {18}
CODIGOS_RAIZ_NO_CONFIABLE = {19}

# Códigos que no agregan nada porque la vigencia ya los informa con su propia
# severidad: 9 es "certificate is not yet valid" y 10 "certificate has
# expired". Observado contra expired.badssl.com, que salía con un
# `cert_vencido` crítico y además un informativo diciendo que no se pudo
# verificar la cadena, como si fueran dos problemas.
CODIGOS_DE_VIGENCIA = {9, 10}


class HerramientaNoDisponible(RuntimeError):
    """No se encontró openssl."""


@dataclass(frozen=True)
class Certificado:
    subject: str
    issuer: str
    nombre_comun: str | None
    desde: date | None
    hasta: date | None
    firma: str | None
    tipo_llave: str | None
    bits_llave: int | None
    nombres: tuple[str, ...]

    @property
    def autofirmado(self) -> bool:
        return bool(self.subject) and self.subject == self.issuer

    def dias_restantes(self, hoy: date) -> int | None:
        """None cuando no se pudo leer el vencimiento: no se inventa."""
        return None if self.hasta is None else (self.hasta - hoy).days


@dataclass(frozen=True)
class ResultadoCertificado:
    objetivo: str
    alcanzable: bool
    cadena: tuple[Certificado, ...]
    codigo_verificacion: int | None
    texto_verificacion: str | None
    evidencia: str
    saludo_cortado: bool = False

    @property
    def hoja(self) -> Certificado | None:
        return self.cadena[0] if self.cadena else None

    @property
    def verificada(self) -> bool:
        """Nunca verdadera sin un certificado que verificar.

        openssl imprime `Verify return code: 0 (ok)` incluso cuando el saludo
        se cortó y nunca llegó un certificado; observado contra
        self-signed.badssl.com. Leer ese 0 como "la cadena verificó" sería
        afirmar algo que no se comprobó.
        """
        return bool(self.cadena) and self.codigo_verificacion == 0


def _exigir_openssl(binario: str) -> str:
    ruta = shutil.which(binario)
    if not ruta:
        raise HerramientaNoDisponible(f"no se encontró el binario {binario!r}")
    return ruta


def _fecha(crudo: str) -> date | None:
    """Lee una fecha de openssl. Devuelve None si no se pudo, sin adivinar."""
    texto = crudo.strip().removesuffix(" GMT").removesuffix(" UTC").strip()
    for formato in ("%b %d %H:%M:%S %Y", "%Y%m%d%H%M%S"):
        try:
            return datetime.strptime(texto, formato).date()
        except ValueError:
            continue
    return None


def _nombres_san(texto: str) -> tuple[str, ...]:
    if not (m := _SAN.search(texto)):
        return ()
    return tuple(
        parte.strip().removeprefix("DNS:").lower()
        for parte in m[1].split(",")
        if parte.strip().lower().startswith("dns:")
    )


def cubre_el_nombre(nombres: tuple[str, ...], objetivo: str) -> bool:
    """Si alguno de los nombres del certificado cubre el objetivo.

    El comodín de un certificado cubre exactamente una etiqueta y solo en la
    posición más a la izquierda: `*.ejemplo.com` cubre `www.ejemplo.com`,
    pero no `ejemplo.com` ni `a.b.ejemplo.com`. Aflojar esto afirmaría que un
    certificado cubre un nombre que ningún navegador aceptaría.
    """
    objetivo = objetivo.lower().rstrip(".")
    for nombre in nombres:
        nombre = nombre.lower().rstrip(".")
        if nombre == objetivo:
            return True
        if nombre.startswith("*."):
            base = nombre[2:]
            if not objetivo.endswith("." + base):
                continue
            etiqueta = objetivo[: -len(base) - 1]
            if etiqueta and "." not in etiqueta:
                return True
    return False


def _leer_certificado(ruta_openssl: str, pem: str) -> Certificado:
    """Analiza un certificado ya recibido. No toca la red."""
    campos = subprocess.run(
        [ruta_openssl, "x509", "-noout", "-subject", "-issuer", "-startdate", "-enddate"],
        input=pem,
        capture_output=True,
        text=True,
        timeout=ESPERA,
    ).stdout
    detalle = subprocess.run(
        [ruta_openssl, "x509", "-noout", "-text"],
        input=pem,
        capture_output=True,
        text=True,
        timeout=ESPERA,
    ).stdout

    valores = {k.lower(): v.strip() for k, v in _CAMPO.findall(campos)}
    subject = valores.get("subject", "")
    return Certificado(
        subject=subject,
        issuer=valores.get("issuer", ""),
        nombre_comun=m[1].strip().lower() if (m := _CN.search(subject)) else None,
        desde=_fecha(valores["notbefore"]) if "notbefore" in valores else None,
        hasta=_fecha(valores["notafter"]) if "notafter" in valores else None,
        firma=m[1] if (m := _FIRMA.search(detalle)) else None,
        tipo_llave=m[1] if (m := _TIPO_LLAVE.search(detalle)) else None,
        bits_llave=int(m[1]) if (m := _LLAVE.search(detalle)) else None,
        nombres=_nombres_san(detalle),
    )


def analizar_saludo(
    salida: str, objetivo: str, evidencia: str, *, binario: str = "openssl"
) -> ResultadoCertificado:
    """Analiza una captura de saludo TLS que ya se tiene.

    Existe para que una futura orquestación pueda alimentar este escáner y
    el de TLS con **un solo** saludo. Dos saludos al mismo host pueden caer
    en nodos distintos de un balanceador y dar datos que no concuerdan, que
    es justo el problema del issue #20.
    """
    ruta = _exigir_openssl(binario)
    pems = _PEM.findall(salida)
    cadena = tuple(_leer_certificado(ruta, pem) for pem in pems)
    # Sin certificado no hubo verificación, por mucho que openssl imprima
    # `Verify return code: 0 (ok)` al final de un saludo cortado. Guardar ese
    # 0 dejaría un resultado que se contradice: nada recibido y cadena "ok".
    m = _VERIFICACION.search(salida) if pems else None
    return ResultadoCertificado(
        objetivo=objetivo,
        alcanzable=bool(pems),
        cadena=cadena,
        codigo_verificacion=int(m[1]) if m else None,
        texto_verificacion=m[2].strip() if m else None,
        evidencia=evidencia,
        saludo_cortado=not pems and bool(_SIN_CERTIFICADO.search(salida)),
    )


def revisar(
    objetivo: str,
    control: ControlDeAlcance,
    almacen: AlmacenDeEvidencia,
    *,
    puerto: int = 443,
    binario: str = "openssl",
    hoy: date | None = None,
) -> ResultadoCertificado:
    """Revisa un objetivo autorizado. El alcance se valida antes de conectar."""
    nombre = control.exigir(objetivo, hoy=hoy)
    ruta = _exigir_openssl(binario)

    argumentos = [
        ruta,
        "s_client",
        "-connect",
        f"{nombre}:{puerto}",
        "-servername",
        nombre,
        "-showcerts",
    ]
    try:
        proc = subprocess.run(
            argumentos, input="", capture_output=True, text=True, timeout=ESPERA
        )
        salida, error, codigo = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired:
        salida, error, codigo = "", f"sin respuesta en {ESPERA}s", 124

    version = subprocess.run(
        [ruta, "version"], capture_output=True, text=True, timeout=ESPERA
    ).stdout.strip()
    ev = almacen.guardar(
        herramienta="openssl s_client",
        version_herramienta=version,
        argumentos=tuple(argumentos[1:]),
        objetivo=nombre,
        codigo_salida=codigo,
        salida=salida,
        error=error,
    )
    return analizar_saludo(salida, nombre, ev.identificador, binario=binario)


def _hallazgos_vigencia(r: ResultadoCertificado, hoy: date) -> list[Hallazgo]:
    hoja = r.hoja
    assert hoja is not None
    dias = hoja.dias_restantes(hoy)

    if dias is None:
        # Ver la nota 2 del encabezado: sin fecha legible no hay vigencia
        # que informar.
        return [
            Hallazgo(
                clave="cert_vigencia_ilegible",
                objetivo=r.objetivo,
                titulo="No se pudo leer la fecha de vencimiento del certificado",
                severidad="informativo",
                evidencia=r.evidencia,
                detalle=(
                    "No se afirma nada sobre la vigencia de este certificado: "
                    "sin una fecha legible no hay días restantes que calcular."
                ),
                recomendacion="Verificar a mano el certificado de este host.",
            )
        ]

    if dias < 0:
        return [
            Hallazgo(
                clave="cert_vencido",
                objetivo=r.objetivo,
                titulo=f"El certificado venció hace {-dias} días",
                severidad="critico",
                evidencia=r.evidencia,
                detalle=(
                    f"Venció el {hoja.hasta}. Los navegadores presentan una "
                    "advertencia a pantalla completa, así que el servicio está "
                    "roto para cualquier visitante, no solo degradado."
                ),
                recomendacion="Renovar de inmediato y revisar por qué falló la renovación automática.",
                datos={"hasta": str(hoja.hasta), "dias": dias},
            )
        ]

    if hoja.desde and hoja.desde > hoy:
        return [
            Hallazgo(
                clave="cert_aun_no_valido",
                objetivo=r.objetivo,
                titulo=f"El certificado todavía no es válido (empieza el {hoja.desde})",
                severidad="critico",
                evidencia=r.evidencia,
                detalle=(
                    "El certificado declara una validez que empieza en el "
                    "futuro. Suele ser un reloj desajustado en el servidor o "
                    "un despliegue adelantado; en ambos casos el navegador lo "
                    "rechaza."
                ),
                recomendacion="Revisar la hora del servidor y la fecha de emisión.",
                datos={"desde": str(hoja.desde)},
            )
        ]

    if dias <= DIAS_CRITICO:
        severidad, clave = "alto", "cert_vence_muy_pronto"
    elif dias <= DIAS_AVISO:
        severidad, clave = "medio", "cert_vence_pronto"
    else:
        return [
            Hallazgo(
                clave="cert_vigente",
                objetivo=r.objetivo,
                titulo=f"El certificado vence en {dias} días ({hoja.hasta})",
                severidad="informativo",
                evidencia=r.evidencia,
                detalle="Dentro del margen normal de renovación.",
                recomendacion="Mantener la renovación automática y vigilar que no se detenga.",
                datos={"hasta": str(hoja.hasta), "dias": dias},
            )
        ]

    return [
        Hallazgo(
            clave=clave,
            objetivo=r.objetivo,
            titulo=f"El certificado vence en {dias} días ({hoja.hasta})",
            severidad=severidad,
            evidencia=r.evidencia,
            detalle=(
                "Si la renovación es automática, este aviso indica que ya "
                "debería haber ocurrido y no ocurrió. Un vencimiento deja el "
                "servicio inaccesible, no solo menos seguro."
            ),
            recomendacion="Confirmar que la renovación automática esté funcionando.",
            datos={"hasta": str(hoja.hasta), "dias": dias},
        )
    ]


def _hallazgos_algoritmo(r: ResultadoCertificado) -> list[Hallazgo]:
    hoja = r.hoja
    assert hoja is not None
    out: list[Hallazgo] = []

    firma = (hoja.firma or "").lower()
    if roto := next((h for h in HASHES_ROTOS if h in firma), None):
        out.append(
            Hallazgo(
                clave="cert_hash_roto",
                objetivo=r.objetivo,
                titulo=f"El certificado está firmado con {hoja.firma}",
                severidad="alto",
                evidencia=r.evidencia,
                detalle=(
                    f"{roto.upper()} tiene colisiones demostradas y las "
                    "autoridades de certificación públicas dejaron de usarlo. "
                    "Esto no tiene relación con lo poscuántico: es una firma "
                    "rompible con los computadores de hoy."
                ),
                recomendacion="Reemitir el certificado con SHA-256 o superior.",
                datos={"firma": hoja.firma},
            )
        )

    tipo = (hoja.tipo_llave or "").lower()
    if "rsa" in tipo and hoja.bits_llave and hoja.bits_llave < RSA_MINIMO:
        out.append(
            Hallazgo(
                clave="cert_llave_corta",
                objetivo=r.objetivo,
                titulo=f"La llave RSA es de {hoja.bits_llave} bits",
                severidad="alto",
                evidencia=r.evidencia,
                detalle=(
                    f"Por debajo de {RSA_MINIMO} bits la llave es atacable con "
                    "recursos actuales. Como el hash roto, es un problema de "
                    "hoy y no del futuro cuántico."
                ),
                recomendacion=f"Reemitir con RSA de {RSA_MINIMO} bits o más, o con una curva elíptica.",
                datos={"bits": hoja.bits_llave, "tipo": hoja.tipo_llave},
            )
        )

    return out + _hallazgos_algoritmo_cadena(r)


def _descripcion(c: Certificado) -> str:
    return c.nombre_comun or c.subject or "certificado sin sujeto legible"


def _hallazgos_algoritmo_cadena(r: ResultadoCertificado) -> list[Hallazgo]:
    """Revisa los intermedios, no solo la hoja.

    sha1-intermediate.badssl.com entrega una hoja firmada con SHA-256 y un
    intermedio firmado con SHA-1. Mirando solo la hoja no se veía nada, y un
    cliente que valida la cadena completa rechaza la conexión igual.

    La raíz se excluye a propósito: se confía por estar en el almacén, no por
    su firma, y muchas raíces vigentes siguen siendo autofirmadas con SHA-1
    sin que eso debilite nada.
    """
    out: list[Hallazgo] = []
    intermedios = [c for c in r.cadena[1:] if not c.autofirmado]

    rotos = [
        (c, h)
        for c in intermedios
        if (h := next((x for x in HASHES_ROTOS if x in (c.firma or "").lower()), None))
    ]
    if rotos:
        out.append(
            Hallazgo(
                clave="cert_hash_roto_en_la_cadena",
                objetivo=r.objetivo,
                titulo=f"Un certificado intermedio está firmado con {rotos[0][0].firma}",
                severidad="alto",
                evidencia=r.evidencia,
                detalle=(
                    "La hoja puede estar bien y la conexión falla de todos "
                    "modos: un cliente valida la cadena completa, y "
                    f"{rotos[0][1].upper()} ya no se acepta como firma. "
                    "El intermedio lo elige la autoridad de certificación, "
                    "no el servidor, así que se corrige reemitiendo con una "
                    "autoridad que entregue una cadena moderna."
                ),
                recomendacion="Reemitir con una autoridad cuya cadena no use SHA-1 ni MD5.",
                datos={
                    "intermedios": [
                        {"sujeto": _descripcion(c), "firma": c.firma} for c, _ in rotos
                    ]
                },
            )
        )

    cortas = [
        c
        for c in intermedios
        if "rsa" in (c.tipo_llave or "").lower()
        and c.bits_llave
        and c.bits_llave < RSA_MINIMO
    ]
    if cortas:
        out.append(
            Hallazgo(
                clave="cert_llave_corta_en_la_cadena",
                objetivo=r.objetivo,
                titulo=f"Un certificado intermedio tiene una llave RSA de {cortas[0].bits_llave} bits",
                severidad="alto",
                evidencia=r.evidencia,
                detalle=(
                    f"Por debajo de {RSA_MINIMO} bits la llave es atacable con "
                    "recursos actuales, y una llave débil en un intermedio "
                    "vale tanto como una débil en la hoja: quien la rompa "
                    "puede emitir certificados que la cadena acepta."
                ),
                recomendacion="Reemitir con una autoridad cuya cadena use llaves vigentes.",
                datos={
                    "intermedios": [
                        {"sujeto": _descripcion(c), "bits": c.bits_llave} for c in cortas
                    ]
                },
            )
        )

    return out


def _hallazgos_cadena(r: ResultadoCertificado) -> list[Hallazgo]:
    hoja = r.hoja
    assert hoja is not None
    out: list[Hallazgo] = []
    codigo = r.codigo_verificacion

    if hoja.autofirmado or (codigo in CODIGOS_AUTOFIRMADO):
        out.append(
            Hallazgo(
                clave="cert_autofirmado",
                objetivo=r.objetivo,
                titulo="El certificado es autofirmado",
                severidad="alto",
                evidencia=r.evidencia,
                detalle=(
                    "No lo emitió una autoridad de certificación: el sujeto y "
                    "el emisor son el mismo. Ningún navegador lo acepta sin "
                    "una advertencia, y no prueba quién controla el dominio."
                ),
                recomendacion="Emitir un certificado con una autoridad pública reconocida.",
                datos={"subject": hoja.subject},
            )
        )
    elif codigo in CODIGOS_RAIZ_NO_CONFIABLE:
        out.append(
            Hallazgo(
                clave="cert_raiz_no_confiable",
                objetivo=r.objetivo,
                titulo="La cadena termina en una raíz que esta máquina no reconoce",
                severidad="medio",
                evidencia=r.evidencia,
                detalle=(
                    f"La verificación terminó con el código {codigo} "
                    f"({r.texto_verificacion}). La hoja no es autofirmada: la "
                    f"emitió {hoja.issuer or 'otra entidad'}. Lo que falta es "
                    "la ancla de confianza. Si es una CA interna y el host "
                    "solo atiende equipos de la empresa, es lo esperado; si el "
                    "host es público, todo navegador lo rechaza."
                ),
                recomendacion=(
                    "Confirmar si la raíz es una CA interna deliberada; si el "
                    "host es público, emitir con una autoridad reconocida."
                ),
                datos={"codigo": codigo, "emisor": hoja.issuer},
            )
        )
    elif codigo in CODIGOS_CADENA_INCOMPLETA:
        out.append(
            Hallazgo(
                clave="cert_cadena_incompleta",
                objetivo=r.objetivo,
                titulo="El servidor no entregó la cadena completa",
                severidad="medio",
                evidencia=r.evidencia,
                detalle=(
                    f"La verificación terminó con el código {codigo} "
                    f"({r.texto_verificacion}): falta un certificado "
                    "intermedio. Muchos navegadores lo completan por su "
                    "cuenta y no muestran error, pero clientes sin ese "
                    "respaldo, como bibliotecas de integración y aplicaciones "
                    "móviles, sí fallan. Es la causa típica de un sitio que "
                    '"funciona en el navegador pero no en la API".'
                ),
                recomendacion="Configurar el servidor para enviar los intermedios junto con la hoja.",
                datos={"codigo": codigo, "certificados_recibidos": len(r.cadena)},
            )
        )
    elif codigo in CODIGOS_DE_VIGENCIA:
        pass  # Ya lo informa la vigencia, con su severidad y su fecha.
    elif codigo not in (0, None):
        # Ver la nota 1 del encabezado: no se afirma que la cadena sea
        # inválida, porque el almacén de confianza del operador no es el del
        # cliente.
        out.append(
            Hallazgo(
                clave="cert_cadena_no_verificable",
                objetivo=r.objetivo,
                titulo="La máquina de la revisión no pudo verificar la cadena",
                severidad="informativo",
                evidencia=r.evidencia,
                detalle=(
                    f"La verificación terminó con el código {codigo} "
                    f"({r.texto_verificacion}). No se afirma que la cadena sea "
                    "inválida: el resultado depende del almacén de confianza "
                    "de la máquina que corre la revisión, que no es el de los "
                    "navegadores del cliente."
                ),
                recomendacion="Comprobar con un cliente del lado del cliente antes de concluir.",
                datos={"codigo": codigo, "texto": r.texto_verificacion},
            )
        )

    if not hoja.nombres:
        # Ver la nota 3 del encabezado.
        out.append(
            Hallazgo(
                clave="cert_nombres_ilegibles",
                objetivo=r.objetivo,
                titulo="No se pudo leer la lista de nombres del certificado",
                severidad="informativo",
                evidencia=r.evidencia,
                detalle=(
                    "No se afirma que el certificado deje de cubrir el nombre "
                    "consultado: no se pudo extraer la extensión que lista los "
                    "nombres."
                ),
                recomendacion="Verificar a mano el certificado de este host.",
            )
        )
    elif not cubre_el_nombre(hoja.nombres, r.objetivo):
        out.append(
            Hallazgo(
                clave="cert_nombre_no_cubierto",
                objetivo=r.objetivo,
                titulo=f"El certificado no cubre {r.objetivo}",
                severidad="alto",
                evidencia=r.evidencia,
                detalle=(
                    "Ninguno de los nombres del certificado corresponde al "
                    "nombre consultado, así que el navegador rechaza la "
                    "conexión. Suele ser un host apuntando a un servicio que "
                    "sirve otro dominio."
                ),
                recomendacion="Emitir un certificado que incluya este nombre, o corregir el DNS.",
                datos={"nombres": list(hoja.nombres)},
            )
        )

    return out


def hallazgos(r: ResultadoCertificado, *, hoy: date | None = None) -> list[Hallazgo]:
    """Traduce el resultado a hallazgos, cada uno con su evidencia."""
    hoy = hoy or datetime.now().date()

    if not r.alcanzable or r.hoja is None:
        if r.saludo_cortado:
            # El host habló TLS y cortó antes de entregar el certificado.
            # Observado contra self-signed.badssl.com y sha1-intermediate
            # .badssl.com, y de forma intermitente contra otros hosts del
            # mismo servicio: el mismo objetivo entregó tres certificados en
            # una corrida y ninguno minutos después. Un corte no es un dato
            # sobre el certificado.
            detalle = (
                "El host negoció TLS y cerró la conexión antes de entregar un "
                "certificado. No se afirma nada sobre sus certificados: no "
                "llegó ninguno. Un corte así puede ser intermitente, así que "
                "conviene repetir la revisión antes de concluir algo."
            )
            recomendacion = "Repetir la revisión de este host antes de concluir."
        else:
            detalle = (
                "El servidor no entregó un certificado en el saludo TLS. "
                "Puede no ofrecer HTTPS en este puerto o estar filtrado. "
                "No se afirma nada sobre sus certificados."
            )
            recomendacion = "Confirmar con el cliente si el dominio debería atender HTTPS."
        return [
            Hallazgo(
                clave="cert_sin_certificado",
                objetivo=r.objetivo,
                titulo="No se obtuvo ningún certificado del servidor",
                severidad="informativo",
                evidencia=r.evidencia,
                detalle=detalle,
                recomendacion=recomendacion,
                datos={"saludo_cortado": r.saludo_cortado},
            )
        ]

    return (
        _hallazgos_vigencia(r, hoy)
        + _hallazgos_cadena(r)
        + _hallazgos_algoritmo(r)
    )
