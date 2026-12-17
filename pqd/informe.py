"""Plantilla del informe en español y esquema de priorización.

Issue #15. Cada hallazgo se presenta con cinco cosas: qué pasa, por qué
importa, cómo arreglarlo, cuánto esfuerzo cuesta y qué prioridad tiene. Las
tres primeras ya viven en el `Hallazgo` que produce cada escáner; las dos
últimas se deciden aquí.

Cuatro decisiones que sostienen la honestidad del informe:

1. **El esfuerzo no se infiere, se declara.** Cuánto cuesta habilitar un grupo
   híbrido depende de si el dominio está detrás de un CDN, de quién administra
   el servidor y de qué contrato tienen con su proveedor: nada de eso se ve
   desde internet. Cuando el cliente no lo ha declarado, el informe dice
   `sin declarar` en vez de inventar una estimación. Es el "según lo declarado
   y lo observado" del doc 06 aplicado al campo que más tienta a adivinar.
2. **Un esfuerzo bajo sube la prioridad un escalón; uno alto no la baja.** Un
   hallazgo crítico sigue siendo crítico aunque arreglarlo sea caro. Y un
   esfuerzo sin declarar no promueve nada, porque promover por un esfuerzo que
   nadie declaró es promover por una suposición.
3. **Los hallazgos informativos no son acciones y no entran a la lista de
   prioridades.** Son de dos tipos que conviene no mezclar: lo que no se pudo
   revisar y lo que se observó funcionando en la fecha de la revisión.
4. **La misma acción en varios hosts se dice una sola vez.** Un informe de
   veinte hosts repetía veinte veces el mismo párrafo de "por qué importa", y
   eso vuelve ilegible justo la parte que el cliente tiene que leer. Cada
   grupo lista los hosts afectados con su evidencia, así que no se pierde
   ningún respaldo.
5. **Una persona aprueba antes de enviar.** `markdown()` siempre se puede
   generar, marcado como borrador. `para_enviar()` levanta `SinAprobacion` si
   nadie aprobó. La regla no negociable del doc 00 vive en una excepción, no
   en un párrafo.

Lo que este módulo nunca produce: la afirmación de que una empresa está
segura, ni una calificación global, ni una certificación. Lo que se observó
funcionando se informa como eso y con su fecha, que es lo único que se midió.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .evidencia import SEVERIDADES, Hallazgo
from .indicador import AFIRMACION

# De más urgente a menos. Son plazos, no notas: cada uno nombra cuándo se
# espera la acción, para que el informe se lea como un plan de trabajo.
PRIORIDADES = ("P1", "P2", "P3", "P4")

PLAZOS = {
    "P1": "Esta semana",
    "P2": "Este mes",
    "P3": "Este trimestre",
    "P4": "Registrar y revisar en la próxima revisión",
}

# `sin_declarar` es el valor por defecto a propósito: el esfuerzo lo declara
# el cliente, no lo estima el escáner.
ESFUERZOS = ("sin_declarar", "bajo", "medio", "alto")

ETIQUETAS_DE_ESFUERZO = {
    "sin_declarar": "sin declarar (pendiente de confirmar con el cliente)",
    "bajo": "bajo (un cambio de configuración)",
    "medio": "medio (requiere coordinación o una ventana de mantenimiento)",
    "alto": "alto (depende de un proveedor o de un cambio de arquitectura)",
}

PRIORIDAD_BASE = {"critico": "P1", "alto": "P2", "medio": "P3", "bajo": "P4"}

# Lo que no se pudo revisar. Va a la vista y nunca omitido, por la misma razón
# por la que el indicador cuenta los hosts no evaluables: sacar del informe lo
# que no se midió es la forma más común en que una revisión parece más
# completa de lo que fue.
CLAVES_DE_COBERTURA = frozenset(
    {
        "cert_cadena_no_verificable",
        "cert_nombres_ilegibles",
        "cert_sin_certificado",
        "cert_vigencia_ilegible",
        "dkim_no_observado",
        "dns_sin_respuesta_util",
        "host_saludo_intermitente",
        "host_sin_saludo_tras_varios_intentos",
        "pqc_indeterminado",
        "tls_sin_respuesta",
    }
)

# Controles observados funcionando en la fecha de la revisión. La redacción de
# esta sección es la más delicada del informe: está a una palabra de
# convertirse en el "está segura" que el doc 00 prohíbe.
CLAVES_DE_CONFIRMACION = frozenset(
    {
        "cert_vigente",
        "correo_cerrado_explicitamente",
        "dkim_observado",
        "dmarc_estricto",
        "pqc_intercambio_resistente",
        "spf_estricto",
    }
)

# Titulo corto y neutro de cada clase de hallazgo. El titulo del `Hallazgo` es
# del host ("el certificado venció hace 4267 días"); este es de la clase, y es
# el que encabeza un grupo de varios hosts. Mezclarlos era afirmar la fecha de
# un host sobre todos los demás del grupo.
TITULOS = {
    "cert_vencido": "Certificado vencido",
    "cert_vence_muy_pronto": "Certificado por vencer en días",
    "cert_vence_pronto": "Certificado por vencer",
    "cert_aun_no_valido": "Certificado todavía no vigente",
    "cert_autofirmado": "Certificado autofirmado",
    "cert_raiz_no_confiable": "Cadena que termina en una raíz no reconocida",
    "cert_cadena_incompleta": "Cadena de certificados incompleta",
    "cert_hash_roto": "Certificado firmado con un algoritmo roto",
    "cert_hash_roto_en_la_cadena": "Certificado intermedio con un algoritmo roto",
    "cert_llave_corta": "Llave del certificado por debajo del mínimo",
    "cert_llave_corta_en_la_cadena": "Llave corta en un certificado intermedio",
    "cert_nombre_no_cubierto": "Certificado que no ampara el nombre del servicio",
    "cert_vigente": "Certificado vigente en la fecha de la revisión",
    "cert_sin_certificado": "Sin certificado que revisar",
    "cert_vigencia_ilegible": "Fechas del certificado ilegibles",
    "cert_nombres_ilegibles": "Nombres del certificado ilegibles",
    "cert_cadena_no_verificable": "Cadena no verificable desde esta revisión",
    "tls_sin_1_3": "Sin TLS 1.3",
    "tls_sin_respuesta": "Host sin respuesta al saludo TLS",
    "pqc_intercambio_clasico": "Intercambio de llaves clásico",
    "pqc_intercambio_resistente": "Intercambio de llaves resistente",
    "pqc_firma_clasica": "Firma del certificado clásica",
    "pqc_indeterminado": "Grupo de intercambio indeterminado",
    "host_saludo_intermitente": "Host que responde de forma intermitente",
    "host_sin_saludo_tras_varios_intentos": "Host sin respuesta tras varios intentos",
    "spf_ausente": "Dominio sin SPF",
    "spf_permite_a_cualquiera": "SPF que autoriza a cualquier servidor",
    "spf_neutral": "SPF neutral",
    "spf_suave": "SPF que solo marca el correo suplantado",
    "spf_sin_cierre": "SPF sin mecanismo de cierre",
    "spf_demasiadas_consultas": "SPF sobre el límite de consultas DNS",
    "spf_duplicado": "Dominio con dos registros SPF",
    "spf_estricto": "SPF que pide rechazar el correo no autorizado",
    "spf_delegado": "Política de correo delegada en un tercero",
    "dmarc_ausente": "Dominio sin DMARC",
    "dmarc_sin_accion": "DMARC en modo observación",
    "dmarc_parcial": "DMARC aplicado a una parte del correo",
    "dmarc_parcialmente_aplicado": "DMARC que deja huecos sin cubrir",
    "dmarc_estricto": "DMARC que pide rechazar o cuarentenar",
    "dkim_observado": "DKIM observado",
    "dkim_no_observado": "DKIM no observable desde afuera",
    "dkim_revocado": "Selector DKIM revocado",
    "dns_sin_respuesta_util": "Consulta DNS sin respuesta útil",
    "correo_cerrado_explicitamente": "Dominio que declara no enviar correo",
    "dominio_sin_correo_desprotegido": "Dominio sin correo y sin declararlo",
}

# Por qué le importa al negocio. No repite el título: dice qué se puede hacer
# con esa debilidad, o qué deja de poder hacer el cliente por tenerla.
POR_QUE_IMPORTA = {
    # --- Certificados ---
    "cert_vencido": (
        "Los navegadores bloquean el sitio con una pantalla de advertencia a "
        "pantalla completa. Para un cliente o un comprador eso es equivalente "
        "a una caída, y además es la señal visible que más rápido erosiona la "
        "confianza en una empresa pequeña."
    ),
    "cert_vence_muy_pronto": (
        "Quedan días. Si la renovación automática está detenida y nadie lo "
        "nota, el sitio sale de servicio sin aviso previo, normalmente un fin "
        "de semana."
    ),
    "cert_vence_pronto": (
        "Hay margen para renovar sin urgencia, pero es la ventana en la que "
        "conviene comprobar que la renovación automática sigue funcionando: "
        "casi todos los certificados vencidos empezaron así."
    ),
    "cert_aun_no_valido": (
        "El certificado todavía no entró en vigencia, así que los navegadores "
        "lo rechazan igual que a uno vencido. Suele indicar un reloj mal "
        "configurado en el servidor, que también desajusta registros y "
        "bitácoras."
    ),
    "cert_autofirmado": (
        "Un certificado autofirmado no lo respalda ninguna autoridad, así que "
        "nadie puede distinguir el servidor legítimo de uno suplantado. "
        "Enseña además a los usuarios a aceptar advertencias, que es el "
        "hábito que explotan los ataques de intermediario."
    ),
    "cert_raiz_no_confiable": (
        "La cadena termina en una raíz que las máquinas públicas no "
        "reconocen, así que los visitantes ven una advertencia. Si es una CA "
        "interna puede ser deliberado para un servicio privado, pero entonces "
        "el servicio no debería estar expuesto a internet."
    ),
    "cert_cadena_incompleta": (
        "El servidor no envía los certificados intermedios. Los navegadores "
        "de escritorio suelen completarlos solos, pero muchos clientes de API, "
        "aplicaciones móviles y sistemas de pago no: la falla aparece en las "
        "integraciones y no en la página, que es donde más tarda en "
        "diagnosticarse."
    ),
    "cert_hash_roto": (
        "El certificado está firmado con un algoritmo para el que existen "
        "colisiones demostradas, así que la firma ya no prueba quién lo "
        "emitió. Los navegadores lo rechazan o lo van a rechazar."
    ),
    "cert_hash_roto_en_la_cadena": (
        "La debilidad está en un certificado intermedio, no en el del sitio. "
        "Eso la vuelve invisible en cualquier revisión que solo mire la hoja, "
        "y el resultado es el mismo: la cadena de confianza se apoya en una "
        "firma que ya no prueba nada."
    ),
    "cert_llave_corta": (
        "La llave es más corta de lo que hoy se considera suficiente, así que "
        "el margen de seguridad frente a un atacante con recursos se ha "
        "reducido. Es también el primer requisito que marcan en rojo los "
        "cuestionarios de proveedores."
    ),
    "cert_llave_corta_en_la_cadena": (
        "La llave corta está en un intermedio, así que compromete a todos los "
        "certificados que cuelgan de él, no solo a este sitio."
    ),
    "cert_nombre_no_cubierto": (
        "El certificado no ampara el nombre con el que se llega al servicio, "
        "así que el visitante ve una advertencia de sitio equivocado. Suele "
        "pasar tras mover un dominio o agregar un subdominio, y deja fuera de "
        "servicio justo el nombre nuevo."
    ),
    # --- TLS y poscuántico ---
    "tls_sin_1_3": (
        "El intercambio de llaves poscuántico solo existe en TLS 1.3, así que "
        "sin esta versión la migración no es posible: es el requisito previo "
        "a todo lo demás. Las versiones anteriores arrastran además cifrados "
        "que los cuestionarios de clientes ya rechazan."
    ),
    "pqc_intercambio_clasico": (
        "El intercambio de llaves actual se puede grabar hoy y descifrar "
        "cuando exista un computador cuántico con capacidad suficiente. Es la "
        "estrategia de \"cosechar ahora, descifrar después\", y afecta a todo "
        "lo que viaje por esta conexión y siga siendo sensible dentro de diez "
        "años: contratos, datos de clientes, credenciales."
    ),
    "pqc_firma_clasica": (
        "La firma del certificado es clásica, pero hoy ninguna autoridad "
        "pública emite certificados poscuánticos, así que no hay nada que el "
        "cliente pueda hacer al respecto. Se informa para que quede el "
        "registro, no como una tarea: una firma se verifica en el momento de "
        "la conexión y no se puede falsificar en retrospectiva, que es lo que "
        "la hace menos urgente que el intercambio."
    ),
    # --- Correo ---
    "spf_ausente": (
        "Sin SPF, cualquiera puede enviar correo que diga venir de este "
        "dominio. Es el vector más barato del fraude dirigido a empresas: un "
        "correo del \"gerente\" pidiendo un pago urgente, enviado desde "
        "cualquier servidor del mundo."
    ),
    "spf_permite_a_cualquiera": (
        "El registro existe pero autoriza a todo internet, así que no "
        "protege; es peor que no tenerlo, porque da la impresión contraria en "
        "cualquier revisión superficial."
    ),
    "spf_neutral": (
        "La política le dice al receptor que no saque ninguna conclusión, "
        "así que el dominio queda tan suplantable como si no tuviera SPF."
    ),
    "spf_suave": (
        "El correo suplantado llega marcado como sospechoso en vez de "
        "rechazarse. Es un paso intermedio razonable mientras se inventarían "
        "los remitentes legítimos, pero deja pasar lo que debería frenar."
    ),
    "spf_sin_cierre": (
        "Al registro le falta el mecanismo final que define qué hacer con lo "
        "no autorizado, así que cada receptor decide por su cuenta y el "
        "resultado es impredecible."
    ),
    "spf_demasiadas_consultas": (
        "SPF tiene un límite duro de consultas DNS. Al superarlo, los "
        "receptores descartan la evaluación entera: el dominio queda sin "
        "protección aunque el registro parezca correcto, y el síntoma es que "
        "el correo legítimo empieza a rebotar sin patrón claro."
    ),
    "spf_duplicado": (
        "Con dos registros SPF los receptores anulan los dos. El dominio "
        "queda sin protección, y la causa casi siempre es que dos "
        "proveedores agregaron el suyo sin verse."
    ),
    "dmarc_ausente": (
        "Sin DMARC nadie le dice a los receptores qué hacer con el correo que "
        "falla las comprobaciones, y nadie recibe los reportes. Es también el "
        "control que más piden los clientes grandes y las aseguradoras."
    ),
    "dmarc_sin_accion": (
        "La política está en modo observación, así que el correo suplantado "
        "se entrega igual. Sirve para medir antes de endurecer, pero mientras "
        "siga ahí no protege a nadie."
    ),
    "dmarc_parcial": (
        "La política solo se aplica a una parte del correo, así que el resto "
        "pasa sin control."
    ),
    "dmarc_parcialmente_aplicado": (
        "Hay política, pero no cubre los subdominios o no se aplica al total "
        "del correo. Un atacante usa justamente el hueco que queda."
    ),
    "dominio_sin_correo_desprotegido": (
        "El dominio no envía correo, pero tampoco lo declara, así que puede "
        "usarse para suplantar a la empresa sin que nadie lo note. Es el caso "
        "más barato de cerrar del informe: un registro que dice \"de aquí no "
        "sale correo\"."
    ),
    "dkim_revocado": (
        "Hay un selector publicado con la llave vacía, que es la forma de "
        "revocar. Si sigue en uso, ese correo falla las comprobaciones; si no, "
        "conviene retirarlo para que el inventario de remitentes sea legible."
    ),
    # --- Cobertura: lo que no se pudo revisar ---
    "tls_sin_respuesta": (
        "No hay dato sobre este host. Importa por dos razones opuestas y hay "
        "que decidir cuál aplica: si debería atender HTTPS, está caído; si no "
        "debería, conviene confirmar por qué está en la lista de dominios."
    ),
    "host_sin_saludo_tras_varios_intentos": (
        "Se intentó varias veces y ninguna trajo datos, así que esta revisión "
        "no dice nada sobre la criptografía de este host, ni a favor ni en "
        "contra. Queda registrado que se intentó, con la evidencia de cada "
        "intento."
    ),
    "host_saludo_intermitente": (
        "El host corta conexiones y responde de forma intermitente. Los "
        "hallazgos salen de la captura que respondió y son válidos; lo que "
        "queda señalado es un problema de disponibilidad, que para un cliente "
        "o una integración se ve igual que una caída."
    ),
    "cert_sin_certificado": (
        "No llegó ningún certificado, así que no hay nada que revisar sobre "
        "la identidad de este servicio. No se afirma que esté mal: se afirma "
        "que no se pudo ver."
    ),
    "cert_vigencia_ilegible": (
        "No se pudieron leer las fechas del certificado, así que esta "
        "revisión no puede decir si está vigente. Hay que comprobarlo a mano "
        "antes de darlo por bueno."
    ),
    "cert_nombres_ilegibles": (
        "No se pudo leer qué nombres ampara el certificado, así que no se "
        "puede afirmar que cubra el dominio con el que se llega al servicio."
    ),
    "cert_cadena_no_verificable": (
        "La cadena no se pudo verificar desde esta máquina. No es lo mismo "
        "que una cadena inválida: puede ser una limitación de la revisión, y "
        "el informe no la presenta como una falla del cliente."
    ),
    "pqc_indeterminado": (
        "La conexión no dejó ver qué grupo se negoció, así que no hay "
        "veredicto poscuántico para este host. Sin esto el indicador lo "
        "contaría como clásico, que sería afirmar algo que no se midió."
    ),
    "dns_sin_respuesta_util": (
        "El DNS no devolvió lo que hacía falta, así que este control queda "
        "sin revisar. Conviene repetirlo antes de concluir."
    ),
    "dkim_no_observado": (
        "DKIM no se puede inventariar desde afuera sin conocer los "
        "selectores que usa cada proveedor de correo. Su ausencia en este "
        "informe no significa que no exista: significa que hay que "
        "preguntarlo."
    ),
    # --- Confirmaciones: observado funcionando ---
    "cert_vigente": (
        "El certificado está dentro de su periodo de validez en la fecha de "
        "la revisión. No dice nada sobre si la renovación automática seguirá "
        "funcionando el mes que viene, que es lo que conviene vigilar."
    ),
    "pqc_intercambio_resistente": (
        "El intercambio de llaves de este host ya resiste a un atacante que "
        "grabe el tráfico hoy para descifrarlo cuando exista un computador "
        "cuántico. Es el objetivo de la migración, y lo que queda por hacer "
        "es que no se pierda en el próximo cambio de infraestructura."
    ),
    "spf_estricto": (
        "La política le pide a los receptores rechazar el correo no "
        "autorizado. Conviene mantener el inventario de remitentes al día "
        "para que un proveedor nuevo no empiece a rebotar."
    ),
    "dmarc_estricto": (
        "La política pide rechazar o cuarentenar el correo que falla las "
        "comprobaciones. Es el control que más piden los clientes grandes, "
        "así que conviene poder mostrarlo."
    ),
    "dkim_observado": (
        "Se observó al menos un selector con llave publicada, así que el "
        "correo firmado por él puede verificarse."
    ),
    "correo_cerrado_explicitamente": (
        "El dominio declara que no envía correo, que es exactamente lo que "
        "debe hacer un dominio que no lo envía."
    ),
    # --- Observaciones ---
    "spf_delegado": (
        "El dominio delega su política de correo en un tercero, así que "
        "depende de la higiene de ese proveedor. No es una falla, pero sí una "
        "dependencia que conviene tener anotada."
    ),
}


class SinAprobacion(Exception):
    """Se intentó producir el entregable de un informe que nadie aprobó."""


def prioridad_de(severidad: str, esfuerzo: str = "sin_declarar") -> str:
    """Prioridad a partir de la severidad, con el esfuerzo como ajuste.

    Un esfuerzo bajo sube un escalón (el arreglo barato se hace primero); uno
    medio o alto no baja nada, porque un hallazgo crítico sigue siéndolo
    aunque arreglarlo sea caro. Un esfuerzo sin declarar no mueve nada.
    """
    if severidad not in SEVERIDADES:
        raise ValueError(f"severidad desconocida: {severidad!r}")
    if esfuerzo not in ESFUERZOS:
        raise ValueError(f"esfuerzo desconocido: {esfuerzo!r}")
    if severidad == "informativo":
        raise ValueError(
            "un hallazgo informativo no es una acción y no lleva prioridad; "
            "va a cobertura, a confirmaciones o a observaciones"
        )

    base = PRIORIDAD_BASE[severidad]
    if esfuerzo != "bajo":
        return base
    return PRIORIDADES[max(0, PRIORIDADES.index(base) - 1)]


@dataclass(frozen=True)
class HallazgoPriorizado:
    """Un hallazgo con lo que el informe agrega: esfuerzo y prioridad."""

    hallazgo: Hallazgo
    esfuerzo: str = "sin_declarar"

    def __post_init__(self) -> None:
        if self.esfuerzo not in ESFUERZOS:
            raise ValueError(f"esfuerzo desconocido: {self.esfuerzo!r}")

    @property
    def prioridad(self) -> str:
        return prioridad_de(self.hallazgo.severidad, self.esfuerzo)

    @property
    def plazo(self) -> str:
        return PLAZOS[self.prioridad]

    @property
    def por_que_importa(self) -> str:
        return POR_QUE_IMPORTA[self.hallazgo.clave]

    @property
    def orden(self) -> tuple[int, int, str]:
        """Prioridad primero, severidad después, clave para desempatar."""
        return (
            PRIORIDADES.index(self.prioridad),
            -self.hallazgo.orden,
            self.hallazgo.clave,
        )


@dataclass(frozen=True)
class GrupoDeAccion:
    """La misma accion en varios hosts, dicha una sola vez.

    Un informe de veinte hosts repetia veinte veces el mismo parrafo de "por
    que importa", y eso vuelve ilegible justo la parte que el cliente tiene
    que leer. Se agrupa por clave y severidad juntas: si la misma clave sale
    con severidades distintas en dos hosts, son dos grupos, porque tienen
    plazos distintos.
    """

    clave: str
    severidad: str
    esfuerzo: str
    hallazgos: tuple[Hallazgo, ...]

    @property
    def representante(self) -> Hallazgo:
        return self.hallazgos[0]

    @property
    def prioridad(self) -> str:
        return prioridad_de(self.severidad, self.esfuerzo)

    @property
    def plazo(self) -> str:
        return PLAZOS[self.prioridad]

    @property
    def titulo(self) -> str:
        return TITULOS[self.clave]

    @property
    def por_que_importa(self) -> str:
        return POR_QUE_IMPORTA[self.clave]

    @property
    def hosts(self) -> tuple[str, ...]:
        return tuple(h.objetivo for h in self.hallazgos)

    @property
    def orden(self) -> tuple[int, int, str]:
        return (
            PRIORIDADES.index(self.prioridad),
            -self.representante.orden,
            self.clave,
        )


@dataclass(frozen=True)
class Informe:
    """El informe de una revisión, listo para revisar y aprobar.

    `esfuerzos` mapea clave de hallazgo a esfuerzo declarado por el cliente.
    Lo que no esté ahí queda `sin_declarar`, que es lo correcto mientras nadie
    lo haya declarado.
    """

    cliente: str
    momento: str
    hallazgos: tuple[Hallazgo, ...] = ()
    esfuerzos: dict[str, str] = field(default_factory=dict)
    indicador: dict[str, Any] | None = None
    cambios: dict[str, Any] | None = None
    aprobado_por: str | None = None
    momento_de_aprobacion: str | None = None

    def __post_init__(self) -> None:
        for clave, esfuerzo in self.esfuerzos.items():
            if esfuerzo not in ESFUERZOS:
                raise ValueError(
                    f"esfuerzo desconocido para {clave!r}: {esfuerzo!r}"
                )
        claves = {h.clave for h in self.hallazgos}
        sin_texto = sorted(claves - set(POR_QUE_IMPORTA))
        if sin_texto:
            raise ValueError(
                "estos hallazgos no tienen escrito por qué importan, así que "
                f"el informe saldría con una sección vacía: {sin_texto}"
            )
        sin_titulo = sorted(claves - set(TITULOS))
        if sin_titulo:
            raise ValueError(
                "estos hallazgos no tienen título de clase, así que el informe "
                f"no sabría cómo encabezarlos: {sin_titulo}"
            )

    @classmethod
    def desde_hallazgos(
        cls,
        cliente: str,
        hallazgos: Iterable[Hallazgo],
        *,
        esfuerzos: dict[str, str] | None = None,
        indicador: dict[str, Any] | None = None,
        cambios: dict[str, Any] | None = None,
        momento: str | None = None,
    ) -> Informe:
        return cls(
            cliente=cliente,
            momento=momento or datetime.now(timezone.utc).isoformat(timespec="seconds"),
            hallazgos=tuple(hallazgos),
            esfuerzos=dict(esfuerzos or {}),
            indicador=indicador,
            cambios=cambios,
        )

    # --- Los cuatro grupos -------------------------------------------------

    def _priorizado(self, h: Hallazgo) -> HallazgoPriorizado:
        return HallazgoPriorizado(
            hallazgo=h, esfuerzo=self.esfuerzos.get(h.clave, "sin_declarar")
        )

    @property
    def acciones(self) -> tuple[HallazgoPriorizado, ...]:
        """Lo que hay que hacer, de lo más urgente a lo menos.

        Una clave de cobertura nunca entra acá aunque su severidad lo
        permitiera: no es una tarea para el cliente, es un límite de la
        revisión.
        """
        pendientes = [
            h
            for h in self.hallazgos
            if h.severidad != "informativo" and h.clave not in CLAVES_DE_COBERTURA
        ]
        return tuple(sorted((self._priorizado(h) for h in pendientes), key=lambda p: p.orden))

    @property
    def grupos_de_accion(self) -> tuple[GrupoDeAccion, ...]:
        """Las acciones agrupadas por clave y severidad, no por host."""
        juntos: dict[tuple[str, str], list[Hallazgo]] = {}
        for a in self.acciones:
            juntos.setdefault(
                (a.hallazgo.clave, a.hallazgo.severidad), []
            ).append(a.hallazgo)
        grupos = [
            GrupoDeAccion(
                clave=clave,
                severidad=severidad,
                esfuerzo=self.esfuerzos.get(clave, "sin_declarar"),
                hallazgos=tuple(sorted(hs, key=lambda h: h.objetivo)),
            )
            for (clave, severidad), hs in juntos.items()
        ]
        return tuple(sorted(grupos, key=lambda g: g.orden))

    @property
    def por_prioridad(self) -> list[tuple[str, list[GrupoDeAccion]]]:
        salida = []
        for p in PRIORIDADES:
            grupo = [g for g in self.grupos_de_accion if g.prioridad == p]
            if grupo:
                salida.append((p, grupo))
        return salida

    @property
    def cobertura(self) -> tuple[Hallazgo, ...]:
        return tuple(
            sorted(
                (h for h in self.hallazgos if h.clave in CLAVES_DE_COBERTURA),
                key=lambda h: (h.objetivo, h.clave),
            )
        )

    @property
    def confirmaciones(self) -> tuple[Hallazgo, ...]:
        return tuple(
            sorted(
                (h for h in self.hallazgos if h.clave in CLAVES_DE_CONFIRMACION),
                key=lambda h: (h.objetivo, h.clave),
            )
        )

    @property
    def observaciones(self) -> tuple[Hallazgo, ...]:
        """Informativos que no son ni cobertura ni confirmación."""
        return tuple(
            sorted(
                (
                    h
                    for h in self.hallazgos
                    if h.severidad == "informativo"
                    and h.clave not in CLAVES_DE_COBERTURA
                    and h.clave not in CLAVES_DE_CONFIRMACION
                ),
                key=lambda h: (h.objetivo, h.clave),
            )
        )

    @property
    def sin_esfuerzo_declarado(self) -> tuple[str, ...]:
        """Claves con acción pendiente y sin esfuerzo declarado."""
        return tuple(
            sorted(
                {
                    a.hallazgo.clave
                    for a in self.acciones
                    if a.esfuerzo == "sin_declarar"
                }
            )
        )

    # --- Aprobación --------------------------------------------------------

    @property
    def aprobado(self) -> bool:
        return bool(self.aprobado_por)

    def aprobar(self, persona: str, *, momento: str | None = None) -> Informe:
        """Devuelve el informe aprobado. No modifica el original."""
        if not persona.strip():
            raise ValueError("la aprobación necesita el nombre de quien aprueba")
        return replace(
            self,
            aprobado_por=persona.strip(),
            momento_de_aprobacion=momento
            or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        )

    def para_enviar(self) -> str:
        """El entregable. Falla si nadie lo aprobó.

        La regla del doc 00 ("una persona aprueba todo lo que sale al
        cliente") vive acá y no en un párrafo de la documentación.
        """
        if not self.aprobado:
            raise SinAprobacion(
                f"el informe de {self.cliente!r} no está aprobado; una persona "
                "tiene que revisarlo antes de que salga al cliente"
            )
        return self.markdown()

    def guardar(self, ruta: Path | str) -> Path:
        """Escribe el entregable aprobado. Fuera del repositorio, siempre."""
        ruta = Path(ruta)
        ruta.parent.mkdir(parents=True, exist_ok=True)
        ruta.write_text(self.para_enviar(), encoding="utf-8")
        return ruta

    # --- El documento ------------------------------------------------------

    def _bloque_de_accion(self, g: GrupoDeAccion) -> list[str]:
        h = g.representante
        lineas = [
            f"#### {g.titulo}",
            "",
            f"- **Prioridad:** {g.prioridad} · {g.plazo}",
            f"- **Esfuerzo:** {ETIQUETAS_DE_ESFUERZO[g.esfuerzo]}",
        ]
        if len(g.hallazgos) == 1:
            lineas += [
                f"- **Host:** {h.objetivo}",
                "",
                f"**Qué pasa.** {h.detalle or h.titulo}",
                "",
            ]
        else:
            # Lo que pasa es distinto en cada host (otra fecha, otro
            # algoritmo), así que va por host y no en un párrafo común: un
            # solo "Qué pasa" afirmaría el caso de uno sobre todos.
            lineas.append(f"- **Hosts afectados:** {len(g.hallazgos)}")
            for x in g.hallazgos:
                lineas.append(
                    f"  - **{x.objetivo}** — {x.titulo}. "
                    f"Evidencia: `{x.evidencia}`"
                )
            lineas.append("")
        lineas += [f"**Por qué importa.** {g.por_que_importa}", ""]
        if h.recomendacion:
            lineas += [f"**Cómo arreglarlo.** {h.recomendacion}", ""]
        if len(g.hallazgos) == 1:
            lineas += [f"**Evidencia:** `{h.evidencia}`", ""]
        return lineas

    @staticmethod
    def _por_clave(
        hallazgos: Iterable[Hallazgo],
    ) -> list[tuple[str, tuple[Hallazgo, ...]]]:
        juntos: dict[str, list[Hallazgo]] = {}
        for h in hallazgos:
            juntos.setdefault(h.clave, []).append(h)
        return [
            (clave, tuple(sorted(hs, key=lambda h: h.objetivo)))
            for clave, hs in sorted(juntos.items())
        ]

    @staticmethod
    def _bloque_informativo(clave: str, hs: tuple[Hallazgo, ...]) -> list[str]:
        """Un bloque por clase de hallazgo, con un renglón por host.

        Mismo criterio que en las acciones: el "por qué importa" es de la
        clase y se dice una vez; lo que varía por host va pegado a su host y
        a su evidencia.
        """
        lineas = [f"#### {TITULOS[clave]}", ""]
        for h in hs:
            renglon = f"- **{h.objetivo}** — {h.titulo}."
            if h.detalle and len(hs) == 1:
                renglon += f" {h.detalle}"
            lineas.append(f"{renglon} Evidencia: `{h.evidencia}`")
        lineas.append("")
        lineas.append(f"_Por qué importa:_ {POR_QUE_IMPORTA[clave]}")

        recomendaciones = {h.recomendacion for h in hs if h.recomendacion}
        if len(recomendaciones) == 1:
            lineas.append(f"_Qué hacer:_ {recomendaciones.pop()}")
        elif recomendaciones:
            # Dos hosts con la misma clase y distinta recomendación: cada una
            # va con su host, porque no son intercambiables.
            lineas.append("_Qué hacer:_")
            for h in hs:
                if h.recomendacion:
                    lineas.append(f"  - {h.objetivo}: {h.recomendacion}")
        lineas.append("")
        return lineas

    def markdown(self) -> str:
        p: list[str] = []
        p.append(f"# Diagnóstico de preparación poscuántica — {self.cliente}")
        p.append("")
        p.append(f"Revisión del {self.momento}.")
        p.append("")

        if self.aprobado:
            p.append(
                f"Revisado y aprobado por {self.aprobado_por} "
                f"el {self.momento_de_aprobacion}."
            )
        else:
            p.append(
                "> **BORRADOR — SIN APROBAR.** Este documento no puede salir "
                "al cliente hasta que una persona lo revise y lo apruebe."
            )
        p.append("")

        p.append("## Qué es y qué no es este informe")
        p.append("")
        p.append(AFIRMACION)
        p.append("")
        p.append(
            "Todo lo que sigue está respaldado por la salida de la herramienta "
            "que lo produjo, identificada en cada punto. Lo que no se pudo "
            "revisar tiene su propia sección: no se omite para que el informe "
            "parezca más completo."
        )
        p.append("")

        if self.indicador:
            p.append("## Indicador de avance poscuántico")
            p.append("")
            avance = self.indicador.get("avance")
            p.append(
                f"- **Avance:** {avance}% de los hosts evaluables con "
                "intercambio resistente."
                if avance is not None
                else "- **Avance:** sin dato. No se pudo evaluar ningún host."
            )
            p.append(f"- **Hosts revisados:** {self.indicador.get('hosts_totales')}")
            p.append(
                f"- **No evaluables:** {self.indicador.get('hosts_no_evaluables')}"
            )
            p.append("")

        if self.cambios:
            p.append("## Cambios desde la revisión anterior")
            p.append("")
            aviso = self.cambios.get("advertencia_de_version")
            if aviso:
                p.append(f"> **Atención.** {aviso}")
                p.append("")
            for titulo, clave in (
                ("Aparecieron", "aparecidos"),
                ("Ya no aparecen", "resueltos"),
                ("Cambiaron de severidad", "cambios_de_severidad"),
                ("No se pudieron comprobar", "sin_dato"),
                ("Primera lectura del host", "primeras_lecturas"),
                ("Hosts", "cambios_de_host"),
            ):
                lineas = self.cambios.get(clave) or []
                if lineas:
                    p.append(f"**{titulo}.**")
                    p.extend(f"- {x}" for x in lineas)
                    p.append("")

        p.append("## Acciones por prioridad")
        p.append("")
        if not self.acciones:
            p.append(
                "Esta revisión no encontró acciones pendientes en lo que se "
                "pudo observar desde internet. Eso no significa que la "
                "empresa esté protegida: significa que estos controles, en "
                "esta fecha, se vieron en orden."
            )
            p.append("")
        else:
            if self.sin_esfuerzo_declarado:
                p.append(
                    "El esfuerzo de "
                    f"{len(self.sin_esfuerzo_declarado)} de estas acciones "
                    "está sin declarar: depende de cómo esté administrada la "
                    "infraestructura, que no se ve desde internet. Hay que "
                    "confirmarlo con el cliente antes de cerrar el plan de "
                    "trabajo."
                )
                p.append("")
            for prioridad, grupo in self.por_prioridad:
                p.append(f"### {prioridad} · {PLAZOS[prioridad]}")
                p.append("")
                for g in grupo:
                    p.extend(self._bloque_de_accion(g))

        if self.cobertura:
            p.append("## Lo que no se pudo revisar")
            p.append("")
            p.append(
                "Estos puntos quedaron sin dato. Se listan para que el "
                "alcance de la revisión quede claro y para decidir qué "
                "conviene repetir o preguntar."
            )
            p.append("")
            for clave, hs in self._por_clave(self.cobertura):
                p.extend(self._bloque_informativo(clave, hs))

        if self.confirmaciones:
            p.append("## Observado funcionando en la fecha de la revisión")
            p.append("")
            p.append(
                "Controles concretos que se vieron en orden el día de la "
                "revisión. No es una afirmación sobre la seguridad de la "
                "empresa ni sobre otros días: es lo que se midió, con su "
                "fecha."
            )
            p.append("")
            for clave, hs in self._por_clave(self.confirmaciones):
                p.extend(self._bloque_informativo(clave, hs))

        if self.observaciones:
            p.append("## Otras observaciones")
            p.append("")
            for clave, hs in self._por_clave(self.observaciones):
                p.extend(self._bloque_informativo(clave, hs))

        p.append("## Alcance y límites")
        p.append("")
        p.append(
            "- Esta revisión mira lo que cualquiera ve desde internet. No "
            "entra a los sistemas del cliente, no prueba credenciales y no "
            "modifica nada."
        )
        p.append(
            "- No evalúa la red interna, el código, los equipos del personal "
            "ni los proveedores con los que el cliente comparte datos."
        )
        p.append(
            "- No es una certificación y no habilita a declarar cumplimiento "
            "de ningún estándar."
        )
        p.append(
            "- Cada punto nombra la evidencia que lo respalda; la salida "
            "cruda queda guardada y se puede comprobar."
        )
        p.append("")

        return "\n".join(p).rstrip("\n") + "\n"
