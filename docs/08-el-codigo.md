# 08 · El código que existe

Los documentos 00 a 07 son el plan. Este describe lo que ya está escrito y
corriendo, para que nadie tenga que deducirlo leyendo el paquete entero.

Se actualiza cuando cambia el código, no cuando cambia la intención.

## Mapa del paquete

```
pqd/
├── alcance.py             la lista de dominios autorizados y su validación
├── auditoria.py           bitácora append-only de lo que hace el sistema
├── evidencia.py           almacén de salidas crudas con huella SHA-256 y el tipo Hallazgo
├── revision.py            orquestación: un saludo TLS, dos lecturas
├── indicador.py           indicador de avance poscuántico y su comparación mes a mes
├── estado.py              foto de una revisión y comparación de hallazgos mes a mes
├── informe.py             plantilla del informe en español, prioridades y aprobación
├── alerta.py               qué cambio merece aviso y qué se descarta, con su razón
├── mensual.py              el borrador mensual del agente y quién puede aprobarlo
├── calendario.py           cuándo le toca revisión a cada cliente, según su contrato
└── escaneres/
    ├── saludo.py          captura compartida del saludo TLS y política de reintentos
    ├── texto.py           lectura de la salida de `openssl s_client`
    ├── tls.py             protocolo, grupo negociado y clase poscuántica
    ├── certificado.py     vigencia, cadena, algoritmos y nombres cubiertos
    └── correo.py          SPF, DKIM y DMARC por DNS
```

Sin dependencias de ejecución. El producto envuelve `openssl` y `dig` con
`subprocess` y lee su salida; todo lo demás es biblioteca estándar.

## Las reglas no negociables, y dónde vive cada una

| Regla | Dónde se aplica |
| --- | --- |
| Nada se escanea fuera de los dominios autorizados | `alcance.ControlDeAlcance.exigir()`, llamado **antes** de buscar la herramienta y antes de abrir cualquier conexión |
| Nada se programa fuera de la ventana del contrato | `calendario.Calendario.desde_alcance()` no emite una fecha fuera de la ventana, y una autorización vencida no produce una revisión tardía sino ninguna |
| Solo herramientas de lectura | No hay código de explotación; los escáneres solo leen salida de `openssl` y `dig` |
| Cada hallazgo lleva su evidencia | `evidencia.Hallazgo.__post_init__` levanta `ValueError` si falta: es un error en construcción, no una advertencia |
| Cada alerta conserva su evidencia | `alerta.Alerta.__post_init__` levanta `ValueError` si falta; un cambio que no produce alerta produce un `Descarte` con su razón |
| La evidencia no se altera | `AlmacenDeEvidencia.verificar()` recalcula la huella SHA-256 |
| Registro completo de lo que hace el agente | `auditoria.Auditoria`, un JSONL al que solo se agrega |
| Nunca decir que una empresa "está segura" | `indicador.AFIRMACION` y pruebas que recorren todos los hallazgos buscando esa afirmación |
| Una persona aprueba antes de enviar | `informe.Informe.para_enviar()` levanta `SinAprobacion` mientras nadie haya aprobado; `guardar()` no escribe nada |
| La aprobación se relaja por clase y nunca en bloque | `mensual.Politica` solo sabe relajar una clase a la vez, con nombre y razón; `mensual.NO_SE_RELAJAN` tiene tres clases que no se relajan jamás |

Las pruebas no tocan la red ni lanzan procesos: `pruebas/conftest.py` lo
impide por construcción. Una prueba que de verdad necesite el entorno se marca
con `@pytest.mark.entorno` y el CI la excluye.

## Cómo se revisa un host

```python
from pathlib import Path
from pqd.alcance import Alcance, ControlDeAlcance
from pqd.auditoria import Auditoria
from pqd.evidencia import AlmacenDeEvidencia
from pqd.revision import revisar_host, hallazgos

alcance = Alcance.desde_toml("alcances/ejemplo.toml")
auditoria = Auditoria(Path("salida/auditoria.jsonl"))
control = ControlDeAlcance(alcance, auditoria)
almacen = AlmacenDeEvidencia(Path("salida/evidencia"), auditoria)

r = revisar_host("ejemplo.com", control, almacen)
for h in hallazgos(r):
    print(h.severidad, h.clave, "->", h.evidencia)
```

`revisar_host` abre **un solo** saludo TLS y lo lee dos veces: con el escáner
de TLS y con el de certificados. Dos llamadas separadas abrirían dos
conexiones, y un balanceador puede atenderlas en nodos distintos: el informe
terminaría describiendo un host que nunca existió, con el grupo negociado de
un nodo y el certificado de otro.

La salida nunca va al repositorio. Es información sensible y este repositorio
es público; el `.gitignore` y una verificación del CI lo impiden.

## El informe

`informe.py` convierte una lista de hallazgos en el documento que lee el
cliente. Cada hallazgo se presenta con cinco cosas: qué pasa, por qué importa,
cómo arreglarlo, cuánto esfuerzo cuesta y qué prioridad tiene. Las tres
primeras ya vienen en el `Hallazgo`; las dos últimas las decide este módulo.

```python
from pqd.informe import Informe

inf = Informe.desde_hallazgos(
    "Empresa de Ejemplo S.A.S.",
    hallazgos,                       # los de revision.hallazgos(...)
    esfuerzos={"tls_sin_1_3": "bajo"},   # declarado por el cliente
    indicador={"avance": 25.0, "hosts_totales": 4, "hosts_no_evaluables": 0},
)

inf.markdown()      # el borrador, siempre legible, marcado como borrador
inf.para_enviar()   # SinAprobacion mientras nadie lo haya aprobado

inf.aprobar("Nombre de quien revisó").guardar("entregables/ejemplo.md")
```

Cuatro decisiones del módulo, todas por la misma razón: que el documento no
afirme lo que no se midió.

**El esfuerzo se declara, no se infiere.** Cuánto cuesta habilitar un grupo
híbrido depende de si el dominio está detrás de un CDN, de quién administra el
servidor y de qué contrato tienen con su proveedor: nada de eso se ve desde
internet. Lo que el cliente no declaró sale como `sin declarar`, y el informe
dice cuántas acciones están en ese estado.

**Un esfuerzo bajo sube la prioridad un escalón; uno alto no la baja.** Un
hallazgo crítico sigue siendo crítico aunque arreglarlo sea caro. Y
`sin_declarar` no promueve nada, porque promover por un esfuerzo que nadie
declaró es promover por una suposición.

**Lo informativo no es una acción.** Se parte en tres: lo que no se pudo
revisar (`CLAVES_DE_COBERTURA`), lo que se observó funcionando el día de la
revisión (`CLAVES_DE_CONFIRMACION`) y el resto. Una clave de cobertura no
entra a la lista de tareas aunque su severidad lo permitiera: `pqc_indeterminado`
es "bajo", pero pedirle al cliente que lo arregle sería pedirle que arregle
nuestra falta de datos.

**Una persona aprueba.** `markdown()` siempre se puede generar y sale con un
aviso de borrador; `para_enviar()` y `guardar()` fallan con `SinAprobacion`
mientras nadie haya aprobado. La regla del doc 00 vive en una excepción, no en
un párrafo.

Dos tablas sostienen la plantilla, con una entrada por cada clase de hallazgo
que el producto puede producir: `POR_QUE_IMPORTA` (por qué le importa al
negocio) y `TITULOS` (el título neutro de la clase). Una prueba recorre el
paquete buscando las claves en el código y exige que ninguna quede sin ambas
entradas, así que un escaner nuevo no puede llegar al informe sin que alguien
escriba qué significa para el cliente.

## La decisión de alerta

Entre la comparación de dos meses y el mensaje que recibe el cliente hay una
decisión: qué de todo lo que cambió merece un aviso. `alerta.py` la toma y la
deja escrita.

```python
from pqd.alerta import decidir
from pqd.estado import comparar

decision = decidir(comparar(estado_de_octubre, estado_de_noviembre),
                   comparacion_del_indicador)   # opcional

decision.merece_aviso_inmediato   # algo que no espera al informe mensual
decision.resumen()                # conteos, incluido cuántos cambios se descartaron
decision.markdown()               # el mensaje, con la evidencia de cada alerta
```

Dos urgencias, no cinco: `inmediata` (algo que no espera al informe del mes) y
`mensual` (va en el informe). Una escala más fina obligaría a defender por qué
un aviso es de nivel tres y no de nivel cuatro, y esa discusión no le sirve a
nadie.

**Nada se descarta en silencio.** Un cambio que no produce alerta produce un
`Descarte` con su razón, y `resumen()` dice cuántos hubo. "Se vieron catorce
cambios y se avisaron dos" es la diferencia entre un filtro que se puede
revisar y uno que hay que creer.

**Toda alerta lleva evidencia.** `Alerta.__post_init__` levanta `ValueError` si
falta, igual que `Hallazgo`. Para un host retirado la evidencia es la del mes
anterior, que es la única que existe.

**No poder comprobar no es ni mejora ni retroceso.** Un hallazgo que el mes
pasado estaba y este mes no se pudo leer sale como `sin_comprobar`, nunca como
resuelto. Un retroceso del indicador —de híbrido a clásico, por ejemplo— es la
única clase que entra como inmediata sin depender de una severidad.

**Un host nuevo no estrena hallazgos.** Cuando aparece un host que antes no se
revisaba, sus hallazgos no son novedades del cliente: son la primera lectura de
algo que ya estaba. Se avisa el host (`host_nuevo`) y, aparte, solo sus
hallazgos altos o críticos (`hallazgo_en_host_nuevo`), que son los que hay que
mirar aunque no sean noticia.

**Si el producto cambió, la comparación no es limpia.** La advertencia de
versión de `estado.py` se convierte en una alerta `comparacion_no_limpia` que
encabeza el mensaje como aviso, fuera de las secciones de urgencia: dice qué
versiones se compararon antes de que alguien lea una sola diferencia.

Lo que este módulo no hace es enviar. La decisión queda en una estructura que
la capa de envío lee; el borrador mensual y su aprobación son otro paso.

## El borrador mensual y quién lo aprueba

`mensual.py` es la pieza que el doc 01 señala como el mejor candidato agéntico:
corre sola cada mes, compara con el mes anterior y deja redactado el mensaje.
Lo que agrega sobre `alerta.py` es **quién puede mandarlo**.

```python
from pqd.mensual import BorradorMensual, Politica

borrador = BorradorMensual.desde_decision(decision, informe=informe_del_mes)

borrador.asunto()                      # el asunto del correo
borrador.markdown()                    # el borrador, marcado como borrador
borrador.clases_que_requieren_persona  # qué espera a alguien
borrador.para_enviar()                 # SinAprobacion mientras falte algo

borrador.registrar_en(bitacora)        # queda en la auditoría, lo manden o no
borrador.aprobar("Nombre").guardar("entregables/mayo.md")
```

La regla del doc 04 es que la aprobación humana se mantiene al menos con los
primeros clientes y después se relaja **por tipo de alerta, no en bloque**. Eso
es lo que modela `Politica`, y hay cuatro decisiones detrás.

**La política no tiene un interruptor general.** Se relaja una clase a la vez
con `politica.relajar("host_nuevo", autorizada_por=..., razon=...)`. No existe
`relajar_todo`, y una prueba recorre el módulo para que no aparezca. Relajar en
bloque es exactamente lo que el doc 04 prohíbe, así que no hay forma de
escribirlo sin tocar el código y romper una prueba.

**Toda relajación lleva nombre, fecha y razón.** `Relajacion` falla al
construirse si falta cualquiera de las tres. Una excepción anónima no es una
política, es un agujero: dentro de seis meses nadie sabría quién la autorizó
ni por qué, y el mensaje que sale sin revisión humana lo dice con el nombre de
quien lo autorizó.

**Tres casos no se relajan nunca.** Una comparación que no es limpia, porque es
justamente el caso en que el producto no sabe si el cambio es real; un
retroceso poscuántico, porque es la única alerta que afirma que al cliente le
fue peor; y la primera revisión, porque no hay mes anterior con qué comparar y
no hay nada que automatizar todavía. Están en `NO_SE_RELAJAN` y `Relajacion` se
niega a construirse con cualquiera de las tres.

**Un mensaje aprobado no arrastra un informe sin aprobar.** Si el borrador
lleva un informe, `para_enviar()` exige que el informe también esté aprobado.
Sin eso, aprobar el mensaje mandaría de contrabando un documento que nadie
revisó.

Dos situaciones que no son alertas también deciden si hace falta una persona:
un mes sin cambios (`sin_cambios`, que se puede relajar: "miramos y no cambió
nada" es el mensaje más seguro que existe) y la primera revisión
(`primera_revision`, que no se relaja). Sin eso, un mes tranquilo no tendría
ninguna clase que relajar y quedaría atascado o pasaría de largo, según cómo se
escribiera la condición.

## El calendario de un cliente

`calendario.py` arma, desde el archivo de alcance, las fechas en que le toca
revisión a un cliente. No escanea: dice qué toca y cuándo.

```python
from pqd.calendario import Calendario

c = Calendario.desde_alcance(Alcance.desde_archivo("alcances/cliente.toml"))

c.toca_hoy()                 # ¿hay revisión hoy?
c.proxima()                  # la siguiente, o None si la ventana se cerró
c.atrasadas(hechas=fechas)   # las que pasaron y nadie corrió
c.renovacion_pendiente()     # la autorización se acaba dentro de un periodo
c.markdown()                 # el calendario legible, con lo que no cubre
```

**El calendario sale del contrato, no al revés.** Las fechas se calculan desde
`valido_desde` y la cadencia sale de `frecuencia`, los dos del archivo de
alcance, que a su vez se deriva del contrato firmado. No hay fechas guardadas
aparte que puedan desalinearse: si el contrato cambia, el calendario cambia
solo.

**Nada se programa fuera de la ventana.** Ni un día antes de `valido_desde` ni
uno después de `valido_hasta`. Una prueba recorre las cinco frecuencias y exige
que toda fecha programada caiga dentro de la ventana, y que `alcance.vigente()`
sea cierto ese día.

**Una autorización vencida no produce una revisión tardía.** Produce ninguna, y
el documento lo dice con todas las letras: lo que corresponde ahí es renovar el
contrato. Revisar los sistemas de alguien con una autorización que expiró es
exactamente lo que el doc 06 vincula a la Ley 1273 de 2009.

**Una frecuencia que el producto no sabe calcular falla al armar el
calendario**, antes de cualquier conexión, con `ErrorDeAlcance`. No se convierte
en "mensual" por defecto: un contrato trimestral que se revisa todos los meses
está fuera de lo acordado, y el valor por defecto lo escondería.

**Un comodín no es un objetivo.** `*.ejemplo.com` autoriza subdominios que nadie
enumeró, y desde internet no se pueden adivinar. El calendario los declara como
lo que son —una cobertura, no una lista— en `comodines_sin_enumerar` y en sus
advertencias, para que nadie confunda "está autorizado" con "se está
revisando".

**El calendario avisa con un periodo de antelación** de que la autorización se
acaba. El silencio ahí es un servicio que se detiene sin que nadie se entere, y
el cliente descubriéndolo el mes que no llegó el informe.

Qué se corrió no lo sabe este módulo: `atrasadas()` recibe las fechas hechas
desde afuera —de los estados guardados o de la bitácora— en vez de suponer un
historial. Y el día de la revisión cada objetivo vuelve a pasar por
`ControlDeAlcance.exigir()`: un calendario armado en enero no autoriza nada en
diciembre.

## Requisito de OpenSSL

Las revisiones reales necesitan **OpenSSL 3.5 o superior**. Por debajo, un
servidor que ya soporta intercambio híbrido se informa como clásico, y el
código se niega a capturar para no producir ese falso negativo. El análisis de
una captura ya guardada no exige la versión: lo que importa es con qué se
capturó.

## Lo que el código aprendió contra la red de verdad

Estas no son decisiones de estilo. Cada una salió de una prueba de humo contra
hosts reales, corrigió una afirmación falsa y quedó con su prueba de
regresión.

### `openssl` imprime `Protocol: TLSv1.3` aunque el saludo se haya cortado

Captura real de `self-signed.badssl.com`:

```
no peer certificate available
Negotiated TLS1.3 group: <NULL>
SSL handshake has read 0 bytes and written 1553 bytes
New, (NONE), Cipher is (NONE)
Protocol: TLSv1.3
Verify return code: 0 (ok)
```

Tres afirmaciones falsas en una sola salida: hay línea de protocolo, la
verificación dice "ok" y el grupo aparece como `<NULL>`. Leer la primera como
"host alcanzable" hacía que el escáner informara el intercambio de una
conversación que no ocurrió, y la segunda que el de certificados declarara
verificada una cadena que nadie envió.

`escaneres/texto.py` reconoce los tres marcadores del corte y los dos
escáneres lo consultan antes de afirmar nada. El informe distingue además un
host que **acepta la conexión y la cierra** de uno que **no contesta**:
apuntan a diagnósticos distintos.

Por qué no se vio antes, que importa más que el fallo: la fixtura de saludo
cortado estaba escrita a mano y **no traía** la línea de protocolo, porque
nadie esperaba que estuviera. La prueba pasaba con el fallo intacto. Las
fixturas de corte ahora son capturas reales.

### Un certificado no es la cadena

`sha1-intermediate.badssl.com` entrega una hoja firmada con `sha256` y un
intermedio firmado con `sha1WithRSAEncryption`. Revisar solo la hoja dejaba
invisible el hash roto, y lo mismo pasaba con una llave RSA corta en un
intermedio. El escáner recorre la cadena completa y salta los autofirmados,
que son las raíces.

El código 19 de `openssl` tampoco es "certificado autofirmado": es "raíz
autofirmada que esta máquina no reconoce". La hoja de
`untrusted-root.badssl.com` es `CN=*.badssl.com`, emitida por otra entidad.
Informarla como autofirmada era falso y además apuntaba al arreglo
equivocado; ahora es `cert_raiz_no_confiable`, severidad media, y contempla
que sea una CA interna legítima.

### Un solo saludo puede no ser representativo

Los hosts cortan conexiones de forma intermitente. La política de
`escaneres/saludo.py`:

- se reintenta **solo** una captura inservible, hasta tres veces;
- una captura servible **no se reintenta nunca**: repetirla solo cambia el
  nodo que contesta;
- **cada intento deja su evidencia**, así que se puede sostener cuántas veces
  se intentó y cómo terminó cada vez.

Cuando el host respondió al segundo o tercer intento, el informe lo dice
(`host_saludo_intermitente`) y aclara que los hallazgos salen de la captura
que respondió, que es un problema de disponibilidad y no de criptografía.
Cuando ningún intento trajo datos, lo dice también
(`host_sin_saludo_tras_varios_intentos`): es la diferencia entre un host que
nadie revisó y uno que se revisó tres veces sin obtener datos.

### La ausencia de dato no es un cambio de estado

Lo más fácil de equivocar en la comparación mes a mes, y lo que más daño hace
en un informe. `no_evaluable` es el nivel más bajo de la escalera del
indicador, así que compararlo por orden lo convierte en un escalón más. La
versión anterior producía estas tres frases:

```
a.com: retrocedió de Intercambio híbrido a No evaluable
a.com: mejoró de No evaluable a Intercambio clásico
delta_avance = 50.0     (el avance crudo pasó de 50% a 100%)
```

- La primera decía que un host empeoró cuando lo único que pasó es que este
  mes no se pudo leer. El host puede estar idéntico.
- La segunda decía que un host **mejoró** al quedar en configuración clásica,
  que es el estado vulnerable al que apunta todo el producto.
- La tercera anunciaba cincuenta puntos de progreso sin que nadie tocara un
  servidor: el host clásico dejó de responder, salió del denominador y el
  porcentaje subió solo.

Hoy `mejora` y `retroceso` existen solo cuando los dos meses son evaluables;
lo demás es `sin_dato` o `primera_medida`, con su texto. El delta se calcula
sobre `base_comparable`, los hosts medidos en los dos meses, y
`fuera_de_comparacion` nombra a los que quedaron afuera para que la
restricción no esconda a nadie.

`estado.py` aplica la misma regla a los hallazgos: uno que desaparece solo
está **resuelto** si el host respondió y aun así no apareció; si no respondió
es `sin_dato`. "Resuelto" es una afirmación sobre el trabajo del cliente, no
sobre una medición.

### Repetir el mismo párrafo veinte veces es esconderlo

La primera versión del informe imprimía un bloque por hallazgo. Con cuatro
hosts de prueba ya salían tres bloques idénticos de `tls_sin_1_3` y cuatro de
`pqc_firma_clasica`, cada uno repitiendo entero el párrafo de "por qué
importa": justo la parte que el cliente tiene que leer, vuelta ruido. Ahora se
agrupa por clase y severidad, y cada grupo lista sus hosts con su evidencia.

El mismo cambio destapó algo peor. El encabezado del grupo era el título del
primer hallazgo, y ese título es del host:

```
#### El certificado venció hace 4267 días
- Hosts afectados: 2
  - expired.badssl.com — venció hace 4267 días
  - sha1-intermediate.badssl.com — venció hace 2392 días
```

El encabezado afirmaba de los dos lo que era cierto de uno. De ahí sale la
tabla `TITULOS`: el título de la clase encabeza el grupo, y la fecha de cada
host queda pegada a su host y a su evidencia. Por la misma razón un grupo de
varios hosts no imprime un "qué pasa" común, y dos recomendaciones distintas
para la misma clase se imprimen por separado en vez de elegir una.

### Un 31 de enero no tiene 31 de febrero

Sumar un mes a una fecha no es una operación cerrada. El 31 de enero más un mes
no existe, y las dos salidas fáciles están mal: adelantar al 1 de marzo mueve la
revisión a un mes que no le toca, y encadenar los recortes (enero 31 → febrero
28 → marzo 28) corre todas las fechas siguientes para siempre por culpa de un
mes corto.

`sumar_meses` recorta al último día del mes, y el calendario calcula cada fecha
desde el origen y no sobre la anterior. Un contrato que empieza el 31 queda
revisado el 31 de cada mes que lo tiene y el último día de los que no, sin
arrastre.

### No todo lo que no se avisó es ruido

La primera versión del cierre decía "se descartaron 8 cambios por ser ruido o
buenas noticias". El humo contra la red real mostró que de esos ocho, tres eran
hallazgos de un host que esa revisión veía por primera vez: ni ruido ni buena
noticia, sino puntos que van al informe y no a una alerta. El conteo era
correcto y la explicación no, que es la forma más fácil de mentir con un número
cierto. Hoy las dos frases —la de `alerta.py` y la del cierre del mensaje—
nombran los tres motivos.

El mismo humo destapó otra cosa: un borrador sin aprobar y con informe sin
aprobar se quejaba de una sola de las dos faltas, así que quien la arreglaba
volvía a chocar con la otra. `para_enviar()` ahora nombra todo lo que falta de
una vez.

Y una tercera, más chica: el mensaje aprobado seguía diciendo "esperan revisión
de una persona" en el cierre. La revisión ya había ocurrido; la frase era falsa
desde el momento en que alguien firmó.

### El producto también cambia entre dos meses

La foto de una revisión guarda la versión de `pqd`. Si las dos revisiones
salieron de versiones distintas, una diferencia puede venir del escáner y no
del host, y la comparación lo advierte. No es hipotético: cuando el escáner
de certificados empezó a mirar los intermedios, todos los hallazgos de la
cadena habrían "aparecido" el mismo mes sin que nadie tocara un servidor.

## Un detalle de la evidencia

El identificador de una evidencia se deriva de su contenido. Dos intentos
idénticos en el mismo segundo producen el mismo identificador, porque el
archivo es byte a byte el mismo: no se pierde información, y el conteo de
intentos vive en la bitácora de auditoría, que registra una entrada por
intento.

## Estado de las pruebas

485 pruebas, ninguna toca la red. Cobertura total 99%, con `alcance.py`,
`evidencia.py`, `certificado.py`, `correo.py`, `saludo.py`, `texto.py`,
`revision.py`, `indicador.py`, `estado.py`, `informe.py`, `alerta.py`,
`mensual.py` y `calendario.py` al 100%.

Varias de las guardas están comprobadas por alteración: al quitarlas, un
número conocido de pruebas falla. Es la diferencia entre una prueba que
describe el comportamiento y una que lo sostiene.
