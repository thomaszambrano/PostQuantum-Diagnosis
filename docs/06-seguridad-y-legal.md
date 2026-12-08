# 06 · Seguridad y aspectos legales

Estos puntos no son asesoría legal; hay que revisarlos con un abogado antes del
primer cliente. Son especialmente importantes porque el producto tiene un
componente ofensivo.

## Requisitos legales

- **Autorización escrita.** Revisar sistemas ajenos sin permiso puede ser delito en
  Colombia (la Ley 1273 de 2009 sanciona el acceso abusivo a sistemas
  informáticos). El contrato debe fijar qué dominios se revisan, desde cuándo, con
  qué frecuencia y quién responde si algo falla.
- **Datos del cliente.** Un informe de debilidades es información sensible. Definir
  qué se guarda, dónde, quién accede y por cuánto tiempo, y revisar qué exige la
  Ley 1581 de 2012 sobre datos personales.
- **Proveedores en la nube.** Algunos tienen reglas propias sobre escaneos; conviene
  leerlas antes de revisar sistemas alojados allí.
- **Promesas.** Informar "según lo declarado y lo observado"; nunca "está seguro".
  Limitar la responsabilidad en el contrato.

## Riesgos del producto

- **Falsos negativos.** Si la herramienta de prueba está desactualizada, el informe
  puede decir que algo no es poscuántico cuando sí lo es. (Ver el cuidado de
  OpenSSL 3.5 en la Fase 1.)
- **Competencia gratuita.** Hay revisiones sueltas gratuitas; la propuesta de valor
  debe ser el conjunto y el acompañamiento.

## Reglas de diseño seguro (se aplican en el código)

- **El alcance se aplica en el código, no en el prompt.** Lista de dominios
  autorizados validada por las herramientas en cada ejecución.
- **Solo herramientas de lectura.** Sin explotación ni cambios en los sistemas del
  cliente.
- **Cada hallazgo lleva su evidencia.** Sin evidencia no entra al informe.
- **Aprobación humana** de todo lo que sale al cliente, al menos con los primeros
  clientes.
- **Registro de auditoría completo** de las acciones del agente, útil para demostrar
  que se actuó dentro de la autorización.
- **La validación ofensiva es manual y supervisada**, nunca autónoma.
