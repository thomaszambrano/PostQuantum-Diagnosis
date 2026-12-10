"""Pruebas de la lectura del texto de `openssl s_client`. No tocan la red.

Las salidas de este archivo son capturas reales. La que importa es la del
saludo cortado: trae `Protocol: TLSv1.3` sin que haya habido conversación, y
leerla sin cuidado hacía que el producto afirmara tres cosas falsas a la vez.
"""

from pqd.escaneres.texto import cortado, servible, trae_certificado, trae_protocolo

# self-signed.badssl.com: negoció la versión y cerró sin entregar nada.
CORTADO = """CONNECTED(00000005)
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

# cloudflare.com: un saludo completo, recortado a lo que se lee.
COMPLETO = """CONNECTED(00000005)
---
Certificate chain
 0 s:CN=cloudflare.com
   i:C=US, O=Google Trust Services, CN=WE1
-----BEGIN CERTIFICATE-----
MIIEoDCCA0SgAwIBAgIR
-----END CERTIFICATE-----
---
SSL handshake has read 4919 bytes and written 1657 bytes
Verification: OK
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Negotiated TLS1.3 group: X25519MLKEM768
Protocol: TLSv1.3
Verify return code: 0 (ok)
---
"""

# Un host sin TLS en el puerto: no hay nada, y tampoco marcas de corte.
VACIO = "CONNECTED(00000005)\nsocket closed\n"


def test_la_linea_de_protocolo_no_basta_para_decir_que_hubo_conversacion():
    """La trampa concreta: openssl la imprime igual en un saludo cortado."""
    assert trae_protocolo(CORTADO)
    assert not trae_certificado(CORTADO)
    assert cortado(CORTADO)
    assert not servible(CORTADO)


def test_un_saludo_completo_es_servible():
    assert trae_protocolo(COMPLETO)
    assert trae_certificado(COMPLETO)
    assert not cortado(COMPLETO)
    assert servible(COMPLETO)


def test_una_salida_sin_nada_no_es_servible():
    assert not servible(VACIO)
    assert not cortado(VACIO)


def test_cada_marca_de_corte_alcanza_por_si_sola():
    """Las tres marcas vienen juntas en la salida real, pero cada una basta:
    una versión de openssl que imprima solo alguna igual queda cubierta."""
    for marca in (
        "no peer certificate available",
        "SSL handshake has read 0 bytes and written 1553 bytes",
        "New, (NONE), Cipher is (NONE)",
    ):
        salida = f"CONNECTED(00000005)\n{marca}\nProtocol: TLSv1.3\n"
        assert cortado(salida), marca
        assert not servible(salida), marca


def test_un_certificado_sin_marcas_de_corte_es_servible():
    """Hay cadena que analizar aunque no se lea el protocolo."""
    salida = "Certificate chain\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    assert servible(salida)
    assert not trae_protocolo(salida)
