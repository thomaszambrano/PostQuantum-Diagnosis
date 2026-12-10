"""Revisión de un host: un saludo, dos lecturas, una lista de hallazgos.

Responde la segunda mitad del issue #20. Los escáneres de TLS y de
certificados leen cosas distintas de la misma conversación, así que no tienen
por qué hacer dos. Llamarlos por separado funciona, pero cada llamada abre su
propia conexión y un balanceador puede atenderlas en nodos distintos: el
informe terminaría diciendo que un host negoció un grupo híbrido y que su
certificado es el de otro servidor, un estado en el que el host nunca estuvo.

Aquí se captura una vez y se analiza dos veces. Si el host corta el saludo,
la política de reintentos de `escaneres.saludo` ya se ocupó de darle otra
oportunidad antes de llegar a este punto.

Lo que esta revisión *no* hace: afirmar que el host está bien. Devuelve los
hallazgos de los dos escáneres, cada uno con la evidencia de la captura que
los respalda, y el que corresponda cuando el host estuvo intermitente.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime

from .alcance import ControlDeAlcance
from .escaneres import certificado as esc_certificado
from .escaneres import saludo as esc_saludo
from .escaneres import tls as esc_tls
from .evidencia import AlmacenDeEvidencia, Hallazgo


@dataclass(frozen=True)
class RevisionDeHost:
    """Las dos lecturas de un mismo saludo, con la captura que las produjo."""

    objetivo: str
    saludo: esc_saludo.Saludo
    tls: esc_tls.ResultadoTLS
    certificado: esc_certificado.ResultadoCertificado

    @property
    def evidencia(self) -> str:
        return self.saludo.evidencia

    @property
    def alcanzable(self) -> bool:
        """Si el saludo trajo algo que leer.

        Deliberadamente no es `tls.alcanzable and certificado.alcanzable`: un
        host puede entregar certificado sin que se pueda leer su protocolo, y
        al revés, y en los dos casos hay algo que informar.
        """
        return self.tls.alcanzable or self.certificado.alcanzable


def _hallazgo_de_intentos(r: RevisionDeHost) -> Hallazgo:
    """Lo que dejaron varios intentos, haya respondido el host o no.

    Las dos ramas dicen cosas distintas y las dos son informativas: una avisa
    que los hallazgos salen de la captura que respondio, la otra que no hay
    hallazgos porque ninguna respondio. Ninguna afirma nada de la
    criptografia del host.
    """
    datos = {"intentos": r.saludo.intentos, "evidencias": list(r.saludo.evidencias)}

    if r.saludo.servible:
        return Hallazgo(
            clave="host_saludo_intermitente",
            objetivo=r.objetivo,
            titulo=f"El host respondió al intento {r.saludo.intentos}",
            severidad="informativo",
            evidencia=r.evidencia,
            detalle=(
                f"Los primeros {r.saludo.intentos - 1} saludos se cortaron sin "
                "entregar datos y el siguiente sí respondió. Los hallazgos de "
                "este host salen de la captura que respondió, así que son "
                "válidos; lo que queda dicho es que el host corta conexiones de "
                "forma intermitente, que es un problema de disponibilidad y no de "
                "criptografía."
            ),
            recomendacion=(
                "Revisar con el cliente si hay un balanceador o un filtro "
                "cortando conexiones nuevas."
            ),
            datos=datos,
        )

    return Hallazgo(
        clave="host_sin_saludo_tras_varios_intentos",
        objetivo=r.objetivo,
        titulo=f"Ninguno de los {r.saludo.intentos} intentos trajo datos",
        severidad="informativo",
        evidencia=r.evidencia,
        detalle=(
            f"Se intentó el saludo {r.saludo.intentos} veces y ninguna entregó "
            "datos que leer, así que esta revisión no dice nada sobre la "
            "criptografía de este host: ni a favor ni en contra. Cada intento "
            "dejó su evidencia, de modo que el cliente puede comprobar que se "
            "intentó y cómo terminó cada vez."
        ),
        recomendacion=(
            "Confirmar con el cliente si el host debería atender en este "
            "puerto antes de repetir la revisión."
        ),
        datos=datos,
    )


def revisar_host(
    objetivo: str,
    control: ControlDeAlcance,
    almacen: AlmacenDeEvidencia,
    *,
    puerto: int = 443,
    binario: str = "openssl",
    hoy: date | None = None,
    **opciones_de_captura,
) -> RevisionDeHost:
    """Captura un saludo del objetivo autorizado y lo lee con los dos escáneres.

    El alcance se valida dentro de la captura, antes de cualquier conexión y
    antes de buscar la herramienta.
    """
    s = esc_saludo.capturar(
        objetivo,
        control,
        almacen,
        puerto=puerto,
        binario=binario,
        hoy=hoy,
        **opciones_de_captura,
    )
    return RevisionDeHost(
        objetivo=s.objetivo,
        saludo=s,
        tls=esc_tls.analizar_saludo(s.salida, s.objetivo, s.evidencia, binario=binario),
        certificado=esc_certificado.analizar_saludo(
            s.salida, s.objetivo, s.evidencia, binario=binario
        ),
    )


def hallazgos(r: RevisionDeHost, *, hoy: date | None = None) -> list[Hallazgo]:
    """Los hallazgos de las dos lecturas, ordenados por severidad.

    Un host inalcanzable produce un solo hallazgo de escáner, el de TLS: el
    de certificados diría lo mismo con otras palabras, y dos hallazgos para
    un mismo hecho inflan el informe. Si además hubo reintentos se agrega el
    hallazgo que los cuenta.
    """
    hoy = hoy or datetime.now().date()

    if not r.alcanzable:
        out = list(esc_tls.hallazgos(r.tls))
    else:
        out = list(esc_tls.hallazgos(r.tls)) + list(
            esc_certificado.hallazgos(r.certificado, hoy=hoy)
        )

    # Mas de un intento es un hecho que el informe debe registrar, haya
    # respondido el host al final o no: en un caso explica de donde salen los
    # hallazgos, en el otro por que no hay ninguno sobre criptografia.
    if r.saludo.intentos > 1:
        out.append(_hallazgo_de_intentos(r))

    return sorted(out, key=lambda h: (-h.orden, h.clave))
