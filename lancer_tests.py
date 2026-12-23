"""
Lance tous les tests, un processus par fichier, quatre à la fois (plus rapide).
Les tests de robustesse, les plus longs, sont lancés séparément les uns des autres.

    python lancer_tests.py

Équivalent, l'un après l'autre :  python -m unittest discover -s tests -t .
"""

import glob
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

RACINE = os.path.dirname(os.path.abspath(__file__))


def lister():
    """Ce qu'il faut exécuter : un nom par fichier, un nom par test pour test_robustesse."""
    with open(os.path.join(RACINE, "tests", "test_robustesse.py"), encoding="utf-8") as fichier:
        noms = ["test_robustesse.TestRobustesse." + test
                for test in re.findall(r"def (test_\w+)", fichier.read())]
    for fichier in sorted(glob.glob(os.path.join(RACINE, "tests", "test_*.py"))):
        nom = os.path.basename(fichier)[:-3]
        if nom != "test_robustesse":
            noms.append(nom)
    return noms


def lancer(nom):
    """Exécute un groupe de tests. Renvoie (nom, nombre de tests, réussite, durée, sortie)."""
    debut = time.perf_counter()
    resultat = subprocess.run([sys.executable, "-X", "utf8", "-m", "unittest", "tests." + nom],
                              cwd=RACINE, capture_output=True, text=True, encoding="utf-8")
    nombre = re.search(r"Ran (\d+) test", resultat.stderr)
    return (nom, int(nombre.group(1)) if nombre else 0, resultat.returncode == 0,
            time.perf_counter() - debut, resultat.stderr)


def main():
    total, echecs = 0, 0
    with ThreadPoolExecutor(max_workers=4) as groupe:
        for nom, nombre, reussi, duree, sortie in groupe.map(lancer, lister()):
            total += nombre
            echecs += not reussi
            print("%-30s %3d tests  %6.1f s  %s" % (nom.split(".")[-1], nombre, duree, "OK" if reussi else "ÉCHEC"))
            if not reussi:
                print(sortie)
    print("TOTAL : %d tests, %s" % (total, "tous réussis" if not echecs else "%d groupe(s) en échec" % echecs))
    return 1 if echecs else 0


if __name__ == "__main__":
    sys.exit(main())
