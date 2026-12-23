"""
BLOC 7 - DSA-GS : signature électronique à nonce déterministe.

On utilise le même domaine (p, q, g) que le bloc 5. Clé secrète x, clé publique
y = g^x : la fonction generer_cles du bloc 5 convient aussi ici.
"""

from blocs.bloc1_arithmetique import (
    entier_vers_octets, inverse_mod, octets_vers_entier, pgcd, puissance, taille_octets,
)
from blocs.bloc3_hachage import hash_gs
from blocs.bloc4_alea import kdf_gs
from blocs.bloc5_elgamal import est_dans_groupe


def dsa_hacher(dom, message):
    """e = H(message) mod q."""
    return octets_vers_entier(hash_gs(message)) % dom.q


def dsa_nonce(dom, x, message, compteur):
    """k = kdf(x || H(m) || compteur) mod (q-1) + 1 : un nombre secret propre au message."""
    longueur = taille_octets(dom.q)
    graine = entier_vers_octets(x, longueur) + hash_gs(message) + entier_vers_octets(compteur, 4)
    # 8 octets de plus que q : le "mod" ne favorise alors aucune valeur de k
    return octets_vers_entier(kdf_gs(graine, longueur + 8)) % (dom.q - 1) + 1


def dsa_signer_avec_k(dom, x, e, k):
    """Le calcul de signature avec un k imposé (tests à la main et attaque 1)."""
    r = puissance(dom.g, k, dom.p) % dom.q
    s = inverse_mod(k, dom.q) * (e + x * r) % dom.q
    return r, s


def dsa_signer(dom, x, message):
    """Signe un message (octets). Renvoie le couple (r, s)."""
    e = dsa_hacher(dom, message)
    compteur = 0
    while True:
        k = dsa_nonce(dom, x, message, compteur)
        if pgcd(k, dom.q) == 1:
            r, s = dsa_signer_avec_k(dom, x, e, k)
            if r != 0 and s != 0:
                return r, s
        compteur = compteur + 1                   # cas de rejet : on change de k


def dsa_verifier_hache(dom, y, e, r, s):
    """Vérifie la signature (r, s) à partir du haché e."""
    if not (0 < r < dom.q and 0 < s < dom.q):
        return False
    w = inverse_mod(s, dom.q)
    u1 = e * w % dom.q
    u2 = r * w % dom.q
    v = puissance(dom.g, u1, dom.p) * puissance(y, u2, dom.p) % dom.p % dom.q
    return v == r


def dsa_verifier(dom, y, message, r, s):
    """Vérifie que (r, s) signe `message` avec la clé publique y."""
    return est_dans_groupe(y, dom) and dsa_verifier_hache(dom, y, dsa_hacher(dom, message), r, s)
