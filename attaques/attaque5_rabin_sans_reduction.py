"""
Analyse supplementaire -- Rabin-GS "textbook" en production : M^2 < n, donc pas de reduction !

M = 0xB7 x 8 || K fait 24 octets = 192 bits, donc M^2 fait au plus 384 bits. Avec n de 1024 bits,
c = M^2 mod n = M^2 EXACTEMENT : une simple racine carree ENTIERE (Newton) redonne M, donc K,
sans connaitre p ni q. En mode demo (n de 256 bits) la reduction a lieu et l'attaque echoue.

Parade : remplir le module avant d'elever au carre (bourrage aleatoire de type OAEP, ou
M = redondance || K || alea sur toute la taille de n), afin que M^2 depasse largement n.
"""

import argparse
import os
import time

import attaques  # noqa: F401
from libgs15 import entier_vers_octets, rabin_envelopper, rabin_generer_cles, rabin_ouvrir


def racine_entiere(n):
    """Plus grand entier r tel que r^2 <= n (methode de Newton sur les entiers)."""
    if n < 2:
        return n
    r = 1 << ((n.bit_length() + 1) // 2)          # point de depart >= sqrt(n)
    while True:
        suivant = (r + n // r) // 2
        if suivant >= r:
            return r
        r = suivant


def main(argv=None):
    parseur = argparse.ArgumentParser(description="Rabin-GS sans reduction modulaire")
    parseur.add_argument("--bits", type=int, default=1024, help="taille de n (production : 1024)")
    args = parseur.parse_args(argv)
    n, p, q = rabin_generer_cles(args.bits)
    K = os.urandom(16)
    c = rabin_envelopper(K, n)
    assert rabin_ouvrir(c, p, q) == K
    debut = time.perf_counter()
    M = racine_entiere(c)
    duree = time.perf_counter() - debut
    if M * M == c:
        K_trouve = entier_vers_octets(M, 24)[8:]
        print("n = %d bits, c = %d bits : c est un carre parfait dans Z" % (n.bit_length(), c.bit_length()))
        print("Cle K retrouvee SANS la cle privee en %.6f s : %s" % (duree, "OK" if K_trouve == K else "ECHEC"))
    else:
        print("n = %d bits : M^2 > n, la reduction modulaire a eu lieu ; racine entiere inutile" % n.bit_length())


if __name__ == "__main__":
    main()
