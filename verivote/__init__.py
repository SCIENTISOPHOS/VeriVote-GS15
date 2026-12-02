"""VeriVote-GS : plateforme de vote electronique verifiable (projet GS15).

Le socle cryptographique est dans le module `libgs15` (racine du projet) ;
ce paquet contient le protocole (protocole.py), l'audit (audit.py),
la simulation (simulation.py) et l'interface en ligne de commande (__main__.py).
"""

import os
import sys

# Permet `python -m verivote` depuis la racine comme depuis un autre dossier.
_RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RACINE not in sys.path:
    sys.path.insert(0, _RACINE)
