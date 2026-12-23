"""
BLOC 1 - Arithmétique de base.

Tout le reste du projet repose sur ces fonctions : convertir des octets en grands
entiers, calculer modulo n, et fabriquer de grands nombres premiers.

Convention du projet : les entiers sont écrits en octets en "big-endian"
(l'octet de poids fort est à gauche, comme on écrit un nombre à la main).
"""

import random


class ErreurGS(Exception):
    """Erreur prévue par la bibliothèque (entrée invalide, clé fausse, etc.)."""


# Le sujet autorise `random` UNIQUEMENT pour chercher des nombres premiers.
# SystemRandom utilise l'aléa du système : ses tirages ne sont pas prévisibles.
_alea_premiers = random.SystemRandom()


# ---------------------------------------------------------------------------
# Conversions entre entiers et octets
# ---------------------------------------------------------------------------

def taille_octets(n):
    """Nombre d'octets nécessaires pour écrire l'entier n (au moins 1)."""
    return max(1, (n.bit_length() + 7) // 8)


def entier_vers_octets(n, longueur=None):
    """Entier -> octets. Si `longueur` est donnée, on complète par des zéros à gauche."""
    if n < 0:
        raise ErreurGS("entier_vers_octets : l'entier doit être positif")
    if longueur is None:
        longueur = taille_octets(n)
    if n >= 256 ** longueur:
        raise ErreurGS("entier_vers_octets : %d octets ne suffisent pas" % longueur)
    octets = []
    for _ in range(longueur):
        octets.append(n % 256)      # l'octet de poids faible...
        n = n // 256                # ... puis on passe au suivant
    octets.reverse()                # poids fort à gauche
    return bytes(octets)


def octets_vers_entier(donnees):
    """Octets -> entier (opération inverse)."""
    n = 0
    for octet in donnees:
        n = n * 256 + octet
    return n


# ---------------------------------------------------------------------------
# PGCD, Bézout, inverse modulaire
# ---------------------------------------------------------------------------

def pgcd(a, b):
    """Plus grand commun diviseur (algorithme d'Euclide)."""
    while b != 0:
        a, b = b, a % b
    return abs(a)


def bezout(a, b):
    """Euclide étendu : renvoie (g, u, v) avec a*u + b*v = g = pgcd(a, b)."""
    r0, u0, v0 = a, 1, 0            # ligne 0 : a*1 + b*0 = a
    r1, u1, v1 = b, 0, 1            # ligne 1 : a*0 + b*1 = b
    while r1 != 0:
        quotient = r0 // r1
        r0, r1 = r1, r0 - quotient * r1
        u0, u1 = u1, u0 - quotient * u1
        v0, v1 = v1, v0 - quotient * v1
    if r0 < 0:                      # on veut un pgcd positif
        r0, u0, v0 = -r0, -u0, -v0
    return r0, u0, v0


def inverse_mod(a, n):
    """L'entier u tel que a*u = 1 (mod n). Erreur s'il n'existe pas."""
    g, u, _ = bezout(a % n, n)
    if g != 1:
        raise ErreurGS("inverse_mod : le nombre n'est pas inversible modulo n")
    return u % n


# ---------------------------------------------------------------------------
# Exponentiation modulaire
# ---------------------------------------------------------------------------

def puissance_mod(base, exposant, module):
    """base^exposant mod module, par "carré et multiplication" (square and multiply)."""
    if module <= 0:
        raise ErreurGS("puissance_mod : le module doit être positif")
    if exposant < 0:                              # a^(-e) = (a^-1)^e
        base = inverse_mod(base, module)
        exposant = -exposant
    resultat = 1 % module
    base = base % module
    while exposant > 0:
        if exposant % 2 == 1:                     # bit de poids faible à 1
            resultat = (resultat * base) % module
        base = (base * base) % module             # base, base^2, base^4, base^8...
        exposant = exposant // 2                  # bit suivant
    return resultat


# Le sujet (section 3) autorise pow(a, e, n) une fois notre algorithme écrit ET
# testé : c'est fait dans tests/test_bloc1.py, qui compare les deux. pow() étant
# écrit en C, il est plus rapide. Mettre False fait tourner tout le projet avec
# notre propre fonction (un test le vérifie).
UTILISER_POW = True


def puissance(base, exposant, module):
    """L'exponentiation utilisée partout dans le projet."""
    if UTILISER_POW:
        return pow(base, exposant, module)
    return puissance_mod(base, exposant, module)


# ---------------------------------------------------------------------------
# Nombres premiers
# ---------------------------------------------------------------------------

def crible_eratosthene(limite):
    """Liste des nombres premiers strictement inférieurs à `limite`."""
    premier = [True] * limite
    premier[0:2] = [False, False]                 # 0 et 1 ne sont pas premiers
    for i in range(2, int(limite ** 0.5) + 1):
        if premier[i]:
            for multiple in range(i * i, limite, i):
                premier[multiple] = False
    return [i for i in range(limite) if premier[i]]


PETITS_PREMIERS = crible_eratosthene(50000)
NB_BASES = 20                       # nombre de bases "codé en dur" de miller_rabin(n)


def miller_rabin(n, bases=None):
    """Test de primalité. False = composé (certain) ; True = premier (quasi certain).

    miller_rabin(n, bases) utilise les bases données (pratique pour les tests).
    miller_rabin(n)        utilise NB_BASES bases : erreur inférieure à 4^-20.
    """
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    if bases is None:
        for p in PETITS_PREMIERS[:300]:           # élimination rapide
            if n % p == 0:
                return n == p
        bases = PETITS_PREMIERS[:12]              # 2, 3, 5, ..., 37
        while len(bases) < NB_BASES:
            bases.append(_alea_premiers.randrange(2, n - 1))

    d, s = n - 1, 0                               # on écrit n - 1 = 2^s * d, d impair
    while d % 2 == 0:
        d = d // 2
        s = s + 1

    for a in bases:
        if a % n == 0:
            continue                              # cette base ne peut rien prouver
        x = puissance(a, d, n)
        if x == 1 or x == n - 1:
            continue                              # n réussit pour cette base
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break                             # on a trouvé -1 : n réussit
        else:
            return False                          # jamais -1 : n est composé
    return True


def generer_premier(bits, congru_3_mod_4=False):
    """Nombre premier aléatoire d'exactement `bits` bits (option : p = 3 mod 4)."""
    if bits < 3:
        raise ErreurGS("generer_premier : au moins 3 bits")
    while True:
        p = _alea_premiers.getrandbits(bits)
        p = p | (1 << (bits - 1)) | 1             # bit de poids fort à 1, et impair
        if congru_3_mod_4:
            p = p | 3                             # deux derniers bits à 1 : p = 3 mod 4
        if miller_rabin(p):
            return p


TAILLE_FENETRE = 1 << 16            # nombre de candidats examinés d'un coup


def generer_premier_sur(bits):
    """Renvoie (p, q) avec p = 2q + 1, p et q premiers, p sur `bits` bits exactement.

    On part d'un q0 aléatoire et on examine q0, q0+2, q0+4, ... Un crible raye d'un
    coup tous les candidats dont q OU 2q+1 a un petit diviseur ; Miller-Rabin, qui
    est lent, n'est appliqué qu'aux rares survivants.
    """
    if bits < 5:
        raise ErreurGS("generer_premier_sur : au moins 5 bits")
    while True:
        q0 = _alea_premiers.getrandbits(bits - 1) | (1 << (bits - 2)) | 1
        possible = bytearray([1]) * TAILLE_FENETRE        # possible[k] : q = q0 + 2k
        for s in PETITS_PREMIERS[1:]:                     # premiers impairs
            if s * s > q0:                                # q serait s lui-même : on arrête
                break
            moitie = (s + 1) // 2                         # inverse de 2 modulo s
            k_q = (-q0 * moitie) % s                      # s divise q0 + 2k
            k_p = (-(2 * q0 + 1) * moitie * moitie) % s   # s divise 2(q0 + 2k) + 1
            for k in (k_q, k_p):
                nb = len(range(k, TAILLE_FENETRE, s))
                possible[k::s] = bytes(nb)                # raye k, k+s, k+2s, ...
        for k in range(TAILLE_FENETRE):
            if possible[k]:
                q = q0 + 2 * k
                p = 2 * q + 1
                if p.bit_length() != bits:
                    break                                 # on a dépassé : autre q0
                if miller_rabin(q, [2]) and miller_rabin(p, [2]):     # filtre rapide
                    if miller_rabin(q) and miller_rabin(p):           # test complet
                        return p, q
