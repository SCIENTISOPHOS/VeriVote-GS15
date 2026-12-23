"""
ANALYSE 5 - Une faiblesse de l'enveloppe Rabin telle que le sujet la définit.

M = 0xB7*8 || clé fait 24 octets (192 bits), donc M^2 fait au plus 384 bits. Si n fait
1024 bits, M^2 < n : le "modulo n" ne change RIEN et c = M^2 exactement. Une racine
carrée ordinaire suffit alors pour retrouver la clé, sans connaître p et q.
"""

import argparse
import os
import time

from libgs15 import entier_vers_octets, generer_blum, rabin_envelopper


def racine_entiere(n):
    """Partie entière de la racine carrée de n (méthode de Newton)."""
    if n == 0:
        return 0
    r = 1 << ((n.bit_length() + 1) // 2)          # départ : au-dessus de la racine
    while True:
        suivant = (r + n // r) // 2
        if suivant >= r:
            return r
        r = suivant


def attaquer(c):
    """Renvoie la clé si c est un carré parfait, sinon None."""
    M = racine_entiere(c)
    if M * M != c:
        return None
    return entier_vers_octets(M, 24)[8:]


def main(arguments=None):
    parseur = argparse.ArgumentParser(description="Analyse 5 : enveloppe Rabin sans réduction")
    parseur.parse_args(arguments)
    reussites = []
    for bits in (256, 1024):
        n, _, _ = generer_blum(bits)
        cle = os.urandom(16)
        c = rabin_envelopper(cle, n)
        debut = time.perf_counter()
        trouvee = attaquer(c)
        duree = time.perf_counter() - debut
        reussites.append(trouvee == cle)
        print("n de %4d bits, c de %3d bits : %s" % (
            n.bit_length(), c.bit_length(),
            "clé retrouvée SANS la clé privée en %.3f ms" % (1000 * duree) if trouvee == cle
            else "attaque impossible (M^2 dépasse n, le modulo joue son rôle)"))
    print("Parade : compléter M par de l'aléa jusqu'à la taille de n avant d'élever au carré.")
    return reussites == [False, True]


if __name__ == "__main__":
    main()
