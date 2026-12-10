"""Reconocimiento TLS: versión, intercambio de llaves y firma del certificado.

Solo lectura: un saludo TLS por objetivo, exactamente lo que hace un navegador
al abrir la página. No hay explotación ni cambio alguno en el sistema remoto.

Exige OpenSSL 3.5 o superior. Con 3.0 un servidor que ya soporta el híbrido se
informa como clásico (doc 03), y un falso negativo en el diferenciador del
producto es peor que no medir.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass
from datetime import date

from ..alcance import ControlDeAlcance
from ..evidencia import AlmacenDeEvidencia, Hallazgo
from .texto import cortado

OPENSSL_MINIMO = (3, 5, 0)
ESPERA = 20

# Intercambio de llaves resistente a cuántica. Un híbrido combina un grupo
# clásico con un KEM poscuántico, que es lo que se despliega hoy.
GRUPOS_HIBRIDOS = {
    "x25519mlkem768",
    "secp256r1mlkem768",
    "secp384r1mlkem1024",
    "x25519kyber768draft00",
    "p256kyber768draft00",
    "secp256r1kyber768draft00",
}
GRUPOS_PQ_PUROS = {"mlkem512", "mlkem768", "mlkem1024"}

# Valores con los que openssl informa que NO supo decir el grupo. Tomarlos por
# un grupo clásico afirmaría "su intercambio es clásico" sin haberlo observado,
# que es el falso positivo más caro del producto.
GRUPOS_SIN_DATO = {"", "null", "(null)", "none", "(none)", "-", "unknown"}

# Firmas poscuánticas normalizadas por el NIST.
FIRMAS_PQ = ("mldsa", "ml-dsa", "dilithium", "slhdsa", "slh-dsa", "sphincs", "falcon")

_GRUPO = re.compile(r"Negotiated TLS1\.3 group:\s*(\S+)", re.I)
_PROTOCOLO = re.compile(r"^\s*Protocol\s*:\s*(\S+)", re.I | re.M)
_FIRMA_PAR = re.compile(r"Peer signature type:\s*(\S+)", re.I)
_PEM = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S
)
_FIRMA_CERT = re.compile(r"Signature Algorithm:\s*(\S+)", re.I)


class HerramientaInsuficiente(RuntimeError):
    """La herramienta instalada daría falsos negativos."""


@dataclass(frozen=True)
class ResultadoTLS:
    objetivo: str
    alcanzable: bool
    protocolo: str | None
    grupo: str | None
    firma_par: str | None
    firma_certificado: str | None
    clase_pqc: str
    evidencia: str
    saludo_cortado: bool = False


def version_openssl(binario: str = "openssl") -> tuple[tuple[int, int, int], str]:
    ruta = shutil.which(binario)
    if not ruta:
        raise HerramientaInsuficiente("no se encontró el binario de openssl")
    salida = subprocess.run(
        [ruta, "version"], capture_output=True, text=True, timeout=ESPERA
    ).stdout.strip()
    m = re.search(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", salida)
    if not m:
        raise HerramientaInsuficiente(f"no se pudo leer la versión de openssl: {salida!r}")
    return (int(m[1]), int(m[2]), int(m[3])), salida


def exigir_herramienta(binario: str) -> tuple[str, str]:
    version, texto = version_openssl(binario)
    if version < OPENSSL_MINIMO:
        minimo = ".".join(map(str, OPENSSL_MINIMO))
        raise HerramientaInsuficiente(
            f"openssl {'.'.join(map(str, version))} informaría como clásico un "
            f"servidor que ya soporta intercambio híbrido; se requiere {minimo} "
            "o superior"
        )
    return shutil.which(binario), texto


def _clasificar(grupo: str | None) -> str:
    if not grupo:
        return "desconocido"
    # openssl puede imprimir "<NULL>" u otro centinela en vez del grupo.
    if grupo.strip().strip("<>").lower() in GRUPOS_SIN_DATO:
        return "desconocido"
    g = grupo.replace("_", "").replace("-", "").lower()
    if g in GRUPOS_HIBRIDOS:
        return "hibrido"
    if g in GRUPOS_PQ_PUROS:
        return "pq_puro"
    if any(p in g for p in ("mlkem", "kyber")):
        return "hibrido"
    return "clasico"


def firma_es_pq(firma: str | None) -> bool:
    if not firma:
        return False
    f = firma.replace("_", "").replace("-", "").lower()
    return any(p.replace("-", "") in f for p in FIRMAS_PQ)


def revisar(
    objetivo: str,
    control: ControlDeAlcance,
    almacen: AlmacenDeEvidencia,
    *,
    puerto: int = 443,
    binario: str = "openssl",
    hoy: date | None = None,
    **opciones_de_captura,
) -> ResultadoTLS:
    """Revisa un objetivo autorizado. El alcance se valida antes de conectar.

    La captura y los reintentos viven en `saludo.capturar`, para que esta
    revisión y la de certificados puedan compartir un solo saludo. Ver el
    encabezado de ese módulo y el issue #20.
    """
    from .saludo import capturar  # aquí, porque saludo importa de este módulo

    s = capturar(
        objetivo,
        control,
        almacen,
        puerto=puerto,
        binario=binario,
        hoy=hoy,
        **opciones_de_captura,
    )
    return analizar_saludo(s.salida, s.objetivo, s.evidencia, binario=binario)


def analizar_saludo(
    salida: str, objetivo: str, evidencia: str, *, binario: str = "openssl"
) -> ResultadoTLS:
    """Analiza una captura de saludo que ya se tiene. No toca la red.

    El certificado se lee con `openssl x509` sobre el PEM que ya venía en la
    captura: es un proceso local, no una segunda conexión.

    No se exige openssl 3.5 aquí. El mínimo existe porque una versión vieja
    informaría como clásico un servidor que ya negocia híbrido, y eso se
    decide al capturar, no al leer: `saludo.capturar` lo exige. Analizar una
    captura ajena funciona con cualquier openssl, y sin ninguno si la captura
    no trae certificado.
    """
    grupo = m[1] if (m := _GRUPO.search(salida)) else None
    protocolo = m[1] if (m := _PROTOCOLO.search(salida)) else None
    firma_par = m[1] if (m := _FIRMA_PAR.search(salida)) else None
    # Un saludo cortado trae la linea de protocolo igual. Ver `texto`: leerla
    # como "alcanzable" hacia que el escaner informara el intercambio de una
    # conversacion que no ocurrio.
    alcanzable = bool(protocolo) and not cortado(salida)

    firma_cert = None
    if pem := _PEM.search(salida):
        ruta_openssl = shutil.which(binario)
        if not ruta_openssl:
            raise HerramientaInsuficiente("no se encontró el binario de openssl")
        # El certificado ya está en la salida: esto no toca la red otra vez.
        texto = subprocess.run(
            [ruta_openssl, "x509", "-noout", "-text"],
            input=pem[0],
            capture_output=True,
            text=True,
            timeout=ESPERA,
        ).stdout
        if m := _FIRMA_CERT.search(texto):
            firma_cert = m[1]

    return ResultadoTLS(
        objetivo=objetivo,
        alcanzable=alcanzable,
        protocolo=protocolo,
        grupo=grupo,
        firma_par=firma_par,
        firma_certificado=firma_cert,
        clase_pqc=_clasificar(grupo),
        evidencia=evidencia,
        saludo_cortado=cortado(salida),
    )


def hallazgos(r: ResultadoTLS) -> list[Hallazgo]:
    """Traduce el resultado a hallazgos, cada uno con su evidencia."""
    if not r.alcanzable:
        if r.saludo_cortado:
            # El host habló TLS y cortó. Decir que "no respondió" sería
            # inexacto, y además apunta al diagnóstico equivocado.
            detalle = (
                "El host aceptó la conexión y la cerró antes de completar el "
                "saludo, así que no hay nada que leer sobre su criptografía. "
                "No se afirma nada de su configuración: un corte puede ser "
                "intermitente."
            )
            recomendacion = "Repetir la revisión de este host antes de concluir."
        else:
            detalle = (
                "El servicio no respondió al saludo TLS. Puede no ofrecer "
                "HTTPS en este puerto o estar filtrado."
            )
            recomendacion = (
                "Confirmar con el cliente si el dominio debería atender HTTPS."
            )
        return [
            Hallazgo(
                clave="tls_sin_respuesta",
                objetivo=r.objetivo,
                titulo="No se pudo establecer una conexión TLS",
                severidad="informativo",
                evidencia=r.evidencia,
                detalle=detalle,
                recomendacion=recomendacion,
                datos={"saludo_cortado": r.saludo_cortado},
            )
        ]

    out: list[Hallazgo] = []

    if r.protocolo and r.protocolo.upper() not in ("TLSV1.3",):
        out.append(
            Hallazgo(
                clave="tls_sin_1_3",
                objetivo=r.objetivo,
                titulo=f"La conexión negoció {r.protocolo}, no TLS 1.3",
                severidad="medio",
                evidencia=r.evidencia,
                detalle=(
                    "El intercambio de llaves poscuántico solo existe en "
                    "TLS 1.3. Sin TLS 1.3 la migración no es posible."
                ),
                recomendacion="Habilitar TLS 1.3 antes de plantear la migración poscuántica.",
                datos={"protocolo": r.protocolo},
            )
        )

    if r.clase_pqc == "clasico":
        out.append(
            Hallazgo(
                clave="pqc_intercambio_clasico",
                objetivo=r.objetivo,
                titulo=f"El intercambio de llaves es clásico ({r.grupo})",
                severidad="medio",
                evidencia=r.evidencia,
                detalle=(
                    "El tráfico que se capture hoy podría descifrarse cuando "
                    "exista un computador cuántico con capacidad suficiente "
                    '("harvest now, decrypt later"). Afecta a lo que se '
                    "transmite ahora, no solo al futuro."
                ),
                recomendacion=(
                    "Habilitar un grupo híbrido como X25519MLKEM768 en el "
                    "servidor o en el CDN que atiende el dominio."
                ),
                datos={"grupo": r.grupo},
            )
        )
    elif r.clase_pqc == "desconocido" and r.protocolo == "TLSv1.3":
        # Sin esto el informe no diría nada sobre la postura poscuántica de
        # este host, y un silencio en el diferenciador del producto es peor
        # que un hallazgo incómodo.
        out.append(
            Hallazgo(
                clave="pqc_indeterminado",
                objetivo=r.objetivo,
                titulo="No se pudo determinar el intercambio de llaves",
                severidad="bajo",
                evidencia=r.evidencia,
                detalle=(
                    "La conexión negoció TLS 1.3 pero la herramienta no "
                    "informó el grupo usado. No se afirma nada sobre la "
                    "postura poscuántica de este host."
                ),
                recomendacion="Repetir la revisión; si persiste, verificar a mano.",
            )
        )
    elif r.clase_pqc in ("hibrido", "pq_puro"):
        out.append(
            Hallazgo(
                clave="pqc_intercambio_resistente",
                objetivo=r.objetivo,
                titulo=f"El intercambio de llaves ya resiste a cuántica ({r.grupo})",
                severidad="informativo",
                evidencia=r.evidencia,
                detalle="Observado en el saludo inicial de la conexión.",
                recomendacion="Mantener y vigilar que no vuelva a configuración clásica.",
                datos={"grupo": r.grupo, "clase": r.clase_pqc},
            )
        )

    firma = r.firma_certificado or r.firma_par
    if firma and not firma_es_pq(firma):
        out.append(
            Hallazgo(
                clave="pqc_firma_clasica",
                objetivo=r.objetivo,
                titulo=f"La firma del certificado es clásica ({firma})",
                severidad="bajo",
                evidencia=r.evidencia,
                detalle=(
                    "Hoy es lo normal y lo correcto: las autoridades de "
                    "certificación públicas todavía no emiten certificados "
                    "poscuánticos. Se informa como línea de base, no como "
                    "una falla que haya que corregir ahora."
                ),
                recomendacion=(
                    "Ninguna acción inmediata. Priorizar la agilidad "
                    "criptográfica: poder rotar certificados sin fricción."
                ),
                datos={"firma": firma},
            )
        )

    return out
