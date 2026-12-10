"""Diagnóstico de ciberseguridad y preparación poscuántica.

Reglas no negociables, aplicadas en el código y no en la documentación:

- El alcance se valida en cada ejecución contra una lista de dominios
  autorizados derivada de un contrato firmado.
- Solo herramientas de lectura. Sin explotación ni cambios en los sistemas
  del cliente.
- Cada hallazgo guarda la salida cruda de la herramienta que lo respalda.
- Todo lo que hace el sistema queda en el registro de auditoría.
"""

__version__ = "0.1.0"
