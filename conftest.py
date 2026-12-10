"""Hace que `pqd` se importe sin instalar el paquete.

Sin esto las pruebas solo pasan con `python -m pytest`, que añade el
directorio actual a sys.path. Con `pytest` a secas —como lo haría un CI— la
recolección falla. La alternativa es `pip install -e .`, pero este archivo
evita que las pruebas dependan de un paso previo.
"""

import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))
