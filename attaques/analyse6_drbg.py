"""
ANALYSE 6 - Biais des premières sorties du DRBG.

L'état initial s0 = H(nonce) mod n ne fait que 128 bits. Avec n de 1024 bits, s0^2,
s0^4 et s0^8 restent plus petits que n (ou presque) : le modulo ne joue pas et on sort
les 8 bits de poids faible d'un vrai carré, qui prennent très peu de valeurs.
Parade du projet : jeter les 16 premières sorties (paramètre echauffement).
"""

import argparse
import os
from collections import Counter

from libgs15 import DRBG, generer_blum


def mesurer(n, echauffement, essais, nb_sorties=5):
    """Pour chaque rang de sortie : (nombre de valeurs distinctes, fréquence maximale)."""
    compteurs = [Counter() for _ in range(nb_sorties)]
    for _ in range(essais):
        for compteur, octet in zip(compteurs, DRBG(n, os.urandom(8), echauffement).octets(nb_sorties)):
            compteur[octet] += 1
    return [(len(c), c.most_common(1)[0][1] / essais) for c in compteurs]


def main(arguments=None):
    parseur = argparse.ArgumentParser(description="Analyse 6 : biais du DRBG au démarrage")
    parseur.add_argument("--essais", type=int, default=3000, help="nombre de graines essayées")
    options = parseur.parse_args(arguments)
    n, _, _ = generer_blum(1024)
    print("Module de 1024 bits, %d graines. Idéal : 256 valeurs, 0,4 %% chacune." % options.essais)
    for echauffement in (0, 16):
        print("Sorties jetées au départ : %d" % echauffement)
        for rang, (distinctes, maxi) in enumerate(mesurer(n, echauffement, options.essais), start=1):
            print("   sortie %d : %3d valeurs différentes, la plus fréquente revient dans %4.1f %% des cas"
                  % (rang, distinctes, 100 * maxi))


if __name__ == "__main__":
    main()
