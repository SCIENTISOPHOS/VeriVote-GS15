"""Ajoute la racine du projet au chemin d'import (pour lancer un fichier de test isolement)."""
import os
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if RACINE not in sys.path:
    sys.path.insert(0, RACINE)
