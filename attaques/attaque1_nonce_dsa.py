"""
Attaque 1 -- Reutilisation du nonce DSA.

Deux signatures (r, s1), (r, s2) de messages differents avec le MEME k :
    s1 = k^-1 (e1 + x r)   et   s2 = k^-1 (e2 + x r)   (mod q)
    => s1 - s2 = k^-1 (e1 - e2)  =>  k = (e1 - e2) / (s1 - s2)  (mod q)
    => x = (s1 k - e1) / r  (mod q)
On verifie g^x = y, puis on montre que le nonce deterministe de DSA-GS rend l'accident impossible.
"""

import argparse
import time

import attaques  # noqa: F401
from libgs15 import (
    DRBGGS, dsa_generer_cles, dsa_hacher, dsa_nonce, dsa_signer, dsa_signer_avec_k,
    dsa_verifier, expmod, generer_domaine, inverse_mod,
)


def retrouver_cle(dom, e1, sig1, e2, sig2):
    """Renvoie (k, x) a partir de deux signatures partageant le meme r (donc le meme k)."""
    (r1, s1), (r2, s2) = sig1, sig2
    if r1 != r2:
        raise ValueError("les deux signatures n'ont pas le meme r : k different")
    q = dom.q
    k = ((e1 - e2) * inverse_mod((s1 - s2) % q, q)) % q
    x = ((s1 * k - e1) * inverse_mod(r1, q)) % q
    return k, x


def main(argv=None):
    parseur = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    parseur.add_argument("--bits", type=int, default=128, help="taille de p (128 demo, 1024 production)")
    args = parseur.parse_args(argv)

    drbg = DRBGGS(bits_module=256)
    dom = generer_domaine(args.bits, drbg)
    x, y = dsa_generer_cles(dom, drbg)
    print("Domaine : p de %d bits ; cle publique de la victime y = %d..." % (dom.p.bit_length(), y % 10 ** 12))

    # 1. Signatures FAUTIVES : meme k pour deux messages (fonction bas niveau du labo)
    m1, m2 = b"bulletin numero 1 : OUI", b"bulletin numero 2 : NON"
    e1, e2 = dsa_hacher(dom, m1), dsa_hacher(dom, m2)
    k_secret = drbg.entier_aleatoire(1, dom.q - 1)
    sig1 = dsa_signer_avec_k(dom, x, e1, k_secret)
    sig2 = dsa_signer_avec_k(dom, x, e2, k_secret)
    assert dsa_verifier(dom, y, m1, sig1) and dsa_verifier(dom, y, m2, sig2)
    print("Deux signatures valides publiees, meme r = %d... (indice de la reutilisation de k)" % (sig1[0] % 10 ** 12))

    # 2. Attaque
    debut = time.perf_counter()
    k, x_trouve = retrouver_cle(dom, e1, sig1, e2, sig2)
    duree = time.perf_counter() - debut
    print("k retrouve        : %s" % ("OK" if k == k_secret else "ECHEC"))
    print("x retrouve        : %s  (g^x = y : %s) en %.6f s"
          % ("OK" if x_trouve == x else "ECHEC", expmod(dom.g, x_trouve, dom.p) == y, duree))

    # 3. Consequence : l'attaquant signe ce qu'il veut au nom de la victime
    faux = b"bulletin forge par l'attaquant"
    print("Signature forgee acceptee : %s" % dsa_verifier(dom, y, faux, dsa_signer(dom, x_trouve, faux)))

    # 4. Le nonce deterministe de DSA-GS
    s_a, s_b = dsa_signer(dom, x, m1), dsa_signer(dom, x, m2)
    print("\nDSA-GS (k = kdf(x || H(m) || compteur)) :")
    print("  meme message signe deux fois -> signatures identiques : %s" % (dsa_signer(dom, x, m1) == s_a))
    print("  messages differents -> r differents : %s" % (s_a[0] != s_b[0]))
    print("  k1 = %d..., k2 = %d... : k depend de H(m), deux messages distincts ne partagent k"
          % (dsa_nonce(dom, x, m1, 0) % 10 ** 9, dsa_nonce(dom, x, m2, 0) % 10 ** 9))
    print("  que si H(m1) = H(m2) (collision de HASH-GS) : l'attaque L1 est structurellement exclue,")
    print("  et aucune source d'alea n'est requise au moment de signer (pas de DRBG defaillant possible).")


if __name__ == "__main__":
    main()
