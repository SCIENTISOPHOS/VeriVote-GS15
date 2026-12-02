"""Laboratoires d'attaque du projet (section 7 du sujet). Lancer depuis la racine :

    python -m attaques.attaque1_nonce_dsa
    python -m attaques.attaque2_anniversaires --bits 32
    python -m attaques.attaque3_graine_faible --bits 16
    python -m attaques.attaque4_bordereau
    python -m attaques.attaque5_rabin_sans_reduction      (analyse supplementaire)
"""

import os
import sys

_RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RACINE not in sys.path:
    sys.path.insert(0, _RACINE)
