"""
BLOC 5 - ElGamal-GS homomorphe, logarithme discret borné, preuve de déchiffrement.

C'est le coeur du vote : multiplier les bulletins chiffrés additionne les votes.
"""

from collections import namedtuple

from blocs.bloc1_arithmetique import (
    ErreurGS, entier_vers_octets, generer_premier_sur, inverse_mod, miller_rabin,
    octets_vers_entier, puissance, taille_octets,
)
from blocs.bloc3_hachage import hash_gs

# Les paramètres publics partagés par ElGamal (bloc 5) et DSA (bloc 7) :
# p premier sûr, q = (p-1)/2 premier, g générateur du sous-groupe d'ordre q.
Domaine = namedtuple("Domaine", "p q g")


# ---------------------------------------------------------------------------
# Le domaine
# ---------------------------------------------------------------------------

def generer_domaine(bits, drbg):
    """Fabrique (p, q, g)."""
    p, q = generer_premier_sur(bits)
    g = 1
    while g == 1:
        g = puissance(drbg.entier(2, p - 2), 2, p)      # un carré est d'ordre q (ou 1)
    return Domaine(p, q, g)


def est_dans_groupe(x, dom):
    """x est-il un élément du sous-groupe d'ordre q ? (x^q = 1 mod p)"""
    return 1 <= x < dom.p and puissance(x, dom.q, dom.p) == 1


def defaut_domaine(dom):
    """Renvoie None si (p, q, g) est correct, sinon la phrase qui décrit le défaut."""
    if dom.p != 2 * dom.q + 1:
        return "p est différent de 2q + 1"
    if not miller_rabin(dom.q):
        return "q n'est pas premier"
    if not miller_rabin(dom.p):
        return "p n'est pas premier"
    if dom.g == 1 or not est_dans_groupe(dom.g, dom):
        return "g n'est pas d'ordre q"
    return None


# ---------------------------------------------------------------------------
# Clés, chiffrement, déchiffrement
# ---------------------------------------------------------------------------

def generer_cles(dom, drbg):
    """Couple (secret x, public g^x). Sert pour ElGamal ET pour DSA."""
    x = drbg.entier(2, dom.q - 1)
    return x, puissance(dom.g, x, dom.p)


def elgamal_chiffrer(dom, h, vote, r):
    """(a, b) = (g^r, g^vote * h^r). r doit être un aléa neuf entre 1 et q-1."""
    a = puissance(dom.g, r, dom.p)
    b = puissance(dom.g, vote, dom.p) * puissance(h, r, dom.p) % dom.p
    return a, b


def elgamal_produit(dom, chiffres):
    """Produit de tous les chiffrés : c'est un chiffré de la SOMME des votes."""
    A, B = 1, 1
    for a, b in chiffres:
        A = A * a % dom.p
        B = B * b % dom.p
    return A, B


def elgamal_dechiffrer(dom, x, A, B):
    """Renvoie B * A^(-x) = g^T (et non T lui-même : voir bsgs)."""
    return B * inverse_mod(puissance(A, x, dom.p), dom.p) % dom.p


def bsgs(dom, c, borne):
    """Trouve T entre 0 et `borne` tel que g^T = c (baby-step / giant-step)."""
    m = 1
    while m * m < borne + 1:                      # m = racine carrée de (borne+1), arrondie
        m = m + 1                                 # à l'entier supérieur
    table = {}
    valeur = 1
    for j in range(m):                            # pas de bébé : g^0, g^1, ..., g^(m-1)
        table[valeur] = j
        valeur = valeur * dom.g % dom.p
    pas_geant = inverse_mod(valeur, dom.p)        # valeur vaut maintenant g^m
    for i in range(m):                            # pas de géant : c, c*g^-m, c*g^-2m, ...
        if c in table:
            T = i * m + table[c]
            if T <= borne:
                return T
        c = c * pas_geant % dom.p
    raise ErreurGS("BSGS : aucun total entre 0 et %d ne correspond au chiffré" % borne)


# ---------------------------------------------------------------------------
# Preuve de déchiffrement de Chaum-Pedersen (bonus)
# ---------------------------------------------------------------------------

def _defi(dom, *nombres):
    """Le défi c = H("CP-GS15" || tous les nombres publics) mod q."""
    longueur = taille_octets(dom.p)
    donnees = b"CP-GS15" + b"".join([entier_vers_octets(n, longueur) for n in nombres])
    return octets_vers_entier(hash_gs(donnees)) % dom.q


def cp_prouver(dom, x, h, A, w):
    """Calcule d = A^x et prouve que c'est le même x que dans h = g^x, sans révéler x.

    w est un aléa neuf entre 1 et q-1. Renvoie (d, preuve).
    """
    d = puissance(A, x, dom.p)
    a1 = puissance(dom.g, w, dom.p)               # engagements
    a2 = puissance(A, w, dom.p)
    c = _defi(dom, dom.g, h, A, d, a1, a2)        # défi
    z = (w + c * x) % dom.q                       # réponse
    return d, {"a1": a1, "a2": a2, "z": z}


def cp_verifier(dom, h, A, d, preuve):
    """Vérifie que d = A^x, où x est le secret (inconnu) tel que h = g^x."""
    a1, a2, z = preuve["a1"], preuve["a2"], preuve["z"]
    for nombre in (A, d, a1, a2):
        if not est_dans_groupe(nombre, dom):
            return False
    if not 0 <= z < dom.q:
        return False
    c = _defi(dom, dom.g, h, A, d, a1, a2)
    egalite1 = puissance(dom.g, z, dom.p) == a1 * puissance(h, c, dom.p) % dom.p
    egalite2 = puissance(A, z, dom.p) == a2 * puissance(d, c, dom.p) % dom.p
    return egalite1 and egalite2
