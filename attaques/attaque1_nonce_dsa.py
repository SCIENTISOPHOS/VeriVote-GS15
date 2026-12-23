"""
ATTAQUE 1 - Réutilisation du nombre secret k de DSA.

Si deux messages différents sont signés avec le même k :
    s1 = (e1 + x*r) / k      et      s2 = (e2 + x*r) / k        (modulo q)
En soustrayant, x disparaît :   s1 - s2 = (e1 - e2) / k
On en tire k, puis x : la clé privée est perdue.
"""

import argparse
import time

from libgs15 import (
    DRBG, dsa_hacher, dsa_nonce, dsa_signer, dsa_signer_avec_k, dsa_verifier, generer_blum,
    generer_cles, generer_domaine, inverse_mod, puissance,
)


def retrouver_cle(q, e1, signature1, e2, signature2):
    """Renvoie (k, x) à partir de deux signatures faites avec le même k."""
    r1, s1 = signature1
    r2, s2 = signature2
    if r1 != r2:
        raise ValueError("r différents : ces deux signatures n'ont pas le même k")
    k = (e1 - e2) * inverse_mod(s1 - s2, q) % q
    x = (s1 * k - e1) * inverse_mod(r1, q) % q
    return k, x


def main(arguments=None):
    parseur = argparse.ArgumentParser(description="Attaque 1 : réutilisation du k de DSA")
    parseur.add_argument("--bits", type=int, default=128, help="taille de p (1024 = production)")
    options = parseur.parse_args(arguments)

    # La victime
    n, _, _ = generer_blum(256)
    drbg = DRBG(n, echauffement=16)
    dom = generer_domaine(options.bits, drbg)
    x, y = generer_cles(dom, drbg)
    m1, m2 = b"bulletin de Alice : OUI", b"bulletin de Alice : NON"
    e1, e2 = dsa_hacher(dom, m1), dsa_hacher(dom, m2)

    print("1. La victime signe deux messages avec le MÊME k (erreur volontaire)")
    k = drbg.entier(1, dom.q - 1)
    signature1 = dsa_signer_avec_k(dom, x, e1, k)
    signature2 = dsa_signer_avec_k(dom, x, e2, k)
    print("   signatures valables : %s et %s" % (dsa_verifier(dom, y, m1, *signature1),
                                                 dsa_verifier(dom, y, m2, *signature2)))
    print("   r identiques : %s  <- c'est ce que l'attaquant remarque" % (signature1[0] == signature2[0]))

    print("2. L'attaquant n'utilise que des données publiques")
    debut = time.perf_counter()
    k_trouve, x_trouve = retrouver_cle(dom.q, e1, signature1, e2, signature2)
    duree = time.perf_counter() - debut
    print("   k retrouvé : %s" % (k_trouve == k))
    print("   x retrouvé : %s ; vérification g^x = y : %s ; durée : %.2f ms"
          % (x_trouve == x, puissance(dom.g, x_trouve, dom.p) == y, 1000 * duree))
    faux = b"bulletin invente par l'attaquant"
    fausse_signature = dsa_signer(dom, x_trouve, faux)
    print("   faux message signé à la place de la victime, accepté : %s"
          % dsa_verifier(dom, y, faux, *fausse_signature))

    print("3. La parade de DSA-GS : k = kdf(x || H(message) || compteur)")
    print("   k différents pour les deux messages : %s"
          % (dsa_nonce(dom, x, m1, 0) != dsa_nonce(dom, x, m2, 0)))
    print("   r différents : %s" % (dsa_signer(dom, x, m1)[0] != dsa_signer(dom, x, m2)[0]))
    return x_trouve == x


if __name__ == "__main__":
    main()
