"""
BONUS - Une image PBM chiffrée en ECB puis en CTR.

En ECB, deux blocs clairs identiques donnent deux blocs chiffrés identiques : les zones
unies de l'image restent visibles. En CTR, chaque bloc est mélangé à un flux différent :
on ne voit que du bruit.

Format PBM "P1" : un caractère '0' (blanc) ou '1' (noir) par pixel.
"""

import argparse
import os

from libgs15 import aes_ctr, aes_ecb
from verivote.formats import ecrire_octets

COTE = 192                          # image carrée de 192 x 192 pixels


def dessiner():
    """Une enveloppe de vote et une coche : une liste de caractères '0' et '1'."""
    pixels = []
    for y in range(COTE):
        for x in range(COTE):
            cadre = 16 <= x < 176 and 48 <= y < 168
            interieur = 24 <= x < 168 and 56 <= y < 160
            coche = (56 <= x < 88 and abs(y - (x + 32)) < 10) or (88 <= x < 144 and abs(y - (208 - x)) < 10)
            fente = 48 <= x < 144 and 24 <= y < 32
            noir = (cadre and not interieur) or coche or fente
            pixels.append("1" if noir else "0")
    return "".join(pixels).encode("ascii")


def ecrire_pbm(chemin, donnees):
    """Écrit une image : le bit de poids faible de chaque octet donne la couleur du pixel."""
    pixels = ["1" if octet % 2 == 1 else "0" for octet in donnees[:COTE * COTE]]
    lignes = ["".join(pixels[i:i + 64]) for i in range(0, len(pixels), 64)]
    ecrire_octets(chemin, ("P1\n%d %d\n%s\n" % (COTE, COTE, "\n".join(lignes))).encode("ascii"))


def blocs_distincts(donnees):
    """Nombre de blocs de 16 octets différents."""
    return len({donnees[i:i + 16] for i in range(0, COTE * COTE, 16)})


def main(arguments=None):
    parseur = argparse.ArgumentParser(description="Bonus : image PBM en ECB et en CTR")
    parseur.add_argument("--sortie", default="data/image", help="dossier des trois images")
    options = parseur.parse_args(arguments)
    cle, nonce = os.urandom(16), os.urandom(8)
    clair = dessiner()
    versions = {"1_originale": clair, "2_chiffree_ecb": aes_ecb(cle, clair),
                "3_chiffree_ctr": aes_ctr(cle, nonce, clair)}
    print("%d blocs de 16 pixels" % (len(clair) // 16))
    for nom, donnees in versions.items():
        chemin = "%s/%s.pbm" % (options.sortie, nom)
        ecrire_pbm(chemin, donnees)
        print("   %-36s %4d blocs différents" % (chemin, blocs_distincts(donnees)))
    return versions


if __name__ == "__main__":
    main()
