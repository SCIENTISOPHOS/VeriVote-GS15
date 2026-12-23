"""
ATTAQUE 2 - Paradoxe des anniversaires.

On garde seulement `bits` bits de l'empreinte et on hache des messages jusqu'à en
trouver deux qui donnent la même valeur. Il suffit d'environ racine(2^bits) essais.

Le sujet écrit "320 bits" puis compare à racine(2^32) : on lit donc 32 bits (HASH-GS
ne produit de toute façon que 128 bits).
"""

import argparse
import math
import time

from libgs15 import hash_gs, octets_vers_entier


def empreinte_tronquee(message, bits):
    """Les `bits` premiers bits de l'empreinte."""
    return octets_vers_entier(hash_gs(message)) >> (128 - bits)


def chercher_collision(bits, prefixe):
    """Renvoie (message1, message2, nombre d'essais)."""
    deja_vus = {}
    essais = 0
    while True:
        message = b"%s-%d" % (prefixe, essais)
        essais += 1
        empreinte = empreinte_tronquee(message, bits)
        if empreinte in deja_vus:
            return deja_vus[empreinte], message, essais
        deja_vus[empreinte] = message


def main(arguments=None):
    parseur = argparse.ArgumentParser(description="Attaque 2 : paradoxe des anniversaires")
    parseur.add_argument("--bits", type=int, default=32)
    parseur.add_argument("--repetitions", type=int, default=1)
    options = parseur.parse_args(arguments)
    bits = options.bits

    total, debut = 0, time.perf_counter()
    for i in range(options.repetitions):
        m1, m2, essais = chercher_collision(bits, b"message%d" % i)
        total += essais
        print("Collision après %d essais : %s et %s -> %0*x"
              % (essais, m1.decode(), m2.decode(), (bits + 3) // 4, empreinte_tronquee(m1, bits)))
    duree = time.perf_counter() - debut

    print("Moyenne mesurée            : %.0f essais" % (total / options.repetitions))
    print("racine(2^%d)               : %.0f" % (bits, math.sqrt(2 ** bits)))
    print("Théorie, 1,25*racine(2^%d) : %.0f" % (bits, math.sqrt(math.pi / 2 * 2 ** bits)))
    par_essai = duree / total
    print("Coût d'un essai            : %.0f microsecondes" % (1e6 * par_essai))
    print("À cette vitesse :")
    for b in (64, 128, 256):
        print("   empreinte de %3d bits : 2^%-3d essais, soit %.1e années"
              % (b, b // 2, 2 ** (b / 2) * par_essai / 31557600))
    return m1, m2


if __name__ == "__main__":
    main()
