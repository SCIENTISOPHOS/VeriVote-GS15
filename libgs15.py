"""
libgs15 -- socle cryptographique du projet VeriVote-GS15 (GS15, automne 2026).

Ce module regroupe les 7 blocs normatifs du sujet, plus les bonus :

    Bloc 1  Arithmetique de base (octets <-> entiers, pgcd, Bezout, inverse,
            exponentiation rapide, Miller-Rabin, premiers surs, symbole de Jacobi)
    Bloc 2  AES-GS-128 (corps 0x11D, S-box modifiee, ShiftRows 1,2,3,0) + CTR
            Bonus : dechiffrement complet + mode CBC
    Bloc 3  HASH-GS-128 (Matyas-Meyer-Oseas sur AES-GS, bourrage MD)
            Bonus : HMAC-GS
    Bloc 4  KDF-GS (type MGF1) et DRBG-GS (Blum-Blum-Shub modifie, re-seed)
    Bloc 5  ElGamal-GS exponentiel homomorphe + baby-step/giant-step
            Bonus : preuve de dechiffrement de Chaum-Pedersen
    Bloc 6  Rabin-GS (transport de cle par enveloppe)
    Bloc 7  DSA-GS (signature a nonce deterministe)

Regle du projet : AUCUNE bibliotheque cryptographique (hashlib, hmac, secrets,
Crypto, ssl...) n'est utilisee. Seuls `os.urandom` (entropie) et `random`
(uniquement pour la recherche de nombres premiers) sont importes.

Conventions d'encodage (choix normatifs documentes) :
    * tous les entiers sont convertis en octets en big-endian (poids fort a gauche) ;
    * H(.) designe HASH-GS-128 (16 octets) ; un haché vu comme entier est lu en big-endian.
"""

import os
import random

# Generateur aleatoire reserve a la RECHERCHE DE NOMBRES PREMIERS (autorise par le
# sujet). SystemRandom puise dans os.urandom : les candidats ne sont pas previsibles.
_ALEA_PREMIERS = random.SystemRandom()


class ErreurGS(Exception):
    """Erreur 'propre' levee par la bibliotheque (entree invalide, echec de dechiffrement...)."""


# =============================================================================
# BLOC 1 -- ARITHMETIQUE DE BASE
# =============================================================================

def taille_octets(n):
    """Nombre d'octets necessaires pour ecrire l'entier n >= 0 (au moins 1)."""
    return max(1, (n.bit_length() + 7) // 8)


def entier_vers_octets(n, longueur=None):
    """Entier >= 0 -> octets big-endian.

    Si `longueur` est donnee, la sortie est completee par des zeros a gauche ;
    une erreur est levee si l'entier ne tient pas dans `longueur` octets.
    """
    if n < 0:
        raise ErreurGS("entier_vers_octets : entier negatif")
    if longueur is None:
        longueur = taille_octets(n)
    if n >> (8 * longueur):
        raise ErreurGS("entier_vers_octets : l'entier ne tient pas sur %d octets" % longueur)
    sortie = bytearray(longueur)
    for i in range(longueur - 1, -1, -1):   # on remplit de droite (poids faible) a gauche
        sortie[i] = n & 0xFF
        n >>= 8
    return bytes(sortie)


def octets_vers_entier(donnees):
    """Octets big-endian -> entier >= 0."""
    n = 0
    for octet in donnees:
        n = (n << 8) | octet
    return n


def pgcd(a, b):
    """Plus grand commun diviseur par l'algorithme d'Euclide."""
    a, b = abs(a), abs(b)
    while b:
        a, b = b, a % b
    return a


def bezout(a, b):
    """Algorithme d'Euclide etendu : renvoie (g, u, v) avec a*u + b*v = g = pgcd(a, b).

    Invariants maintenus a chaque tour :  a*u0 + b*v0 = r0  et  a*u1 + b*v1 = r1.
    """
    r0, r1 = a, b
    u0, u1 = 1, 0
    v0, v1 = 0, 1
    while r1 != 0:
        quotient = r0 // r1
        r0, r1 = r1, r0 - quotient * r1
        u0, u1 = u1, u0 - quotient * u1
        v0, v1 = v1, v0 - quotient * v1
    if r0 < 0:                       # pgcd toujours renvoye positif
        r0, u0, v0 = -r0, -u0, -v0
    return r0, u0, v0


def inverse_mod(a, n):
    """Inverse de a modulo n (leve ErreurGS si pgcd(a, n) != 1)."""
    g, u, _ = bezout(a % n, n)
    if g != 1:
        raise ErreurGS("inverse_mod : %d n'est pas inversible modulo n" % a)
    return u % n


def puissance_mod(base, exposant, module):
    """Exponentiation modulaire rapide 'square-and-multiply' (bits lus de gauche a droite).

    Cout : ~log2(exposant) carres + (nombre de bits a 1) multiplications.
    """
    if module <= 0:
        raise ErreurGS("puissance_mod : module <= 0")
    if module == 1:
        return 0
    if exposant < 0:                 # a^(-e) = (a^-1)^e
        base = inverse_mod(base, module)
        exposant = -exposant
    base %= module
    resultat = 1
    for bit in bin(exposant)[2:]:    # bin(13) = '0b1101' -> '1101'
        resultat = (resultat * resultat) % module     # carre a chaque bit
        if bit == "1":
            resultat = (resultat * base) % module     # multiplication si bit a 1
    return resultat


# Le sujet (section 3) autorise pow(a, e, n) APRES avoir implemente et teste notre
# propre exponentiation (cf. tests/test_bloc1_arithmetique.py qui compare les deux).
# pow() est ecrit en C : ~20x plus rapide, indispensable en mode production (1024 bits).
UTILISER_POW_NATIF = True


def expmod(base, exposant, module):
    """Exponentiation modulaire utilisee partout dans le projet (exposant >= 0)."""
    if UTILISER_POW_NATIF:
        return pow(base, exposant, module)
    return puissance_mod(base, exposant, module)


def crible_eratosthene(limite):
    """Liste des nombres premiers < limite (crible d'Eratosthene)."""
    est_premier = bytearray([1]) * limite
    est_premier[0:2] = b"\x00\x00"
    for i in range(2, int(limite ** 0.5) + 1):
        if est_premier[i]:
            est_premier[i * i::i] = bytes(len(range(i * i, limite, i)))
    return [i for i in range(limite) if est_premier[i]]


PETITS_PREMIERS = crible_eratosthene(2000)          # 303 premiers < 2000 (pre-filtrage de Miller-Rabin)
PREMIERS_CRIBLE = crible_eratosthene(50000)[1:]     # premiers impairs < 50000 (crible des premiers surs)
BASES_DETERMINISTES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
NB_BASES_MR = 20     # nombre de bases "hardcode" de miller_rabin(n) : erreur <= 4^-20


def miller_rabin(n, bases=None):
    """Test de primalite de Miller-Rabin.

    * miller_rabin(n, bases) : teste n avec la liste de bases fournie (pour les tests a la main).
    * miller_rabin(n)        : NB_BASES_MR = 20 bases (les 12 premiers nombres premiers,
                               deterministes pour n < 3,3.10^24, + 8 bases aleatoires).

    Principe : on ecrit n - 1 = 2^s * d avec d impair. Si n est premier, pour toute base a,
    soit a^d = 1, soit l'un des a^(2^i d) (0 <= i < s) vaut -1 (mod n).
    Une base qui viole cela est un TEMOIN : n est alors compose a coup sur.
    """
    if bases is None:
        return _miller_rabin_defaut(n)
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    d, s = n - 1, 0
    while d % 2 == 0:           # n - 1 = 2^s * d
        d //= 2
        s += 1
    for a in bases:
        a %= n
        if a in (0, 1, n - 1):  # bases triviales : elles ne prouvent rien
            continue
        x = expmod(a, d, n)
        if x == 1 or x == n - 1:
            continue            # n passe le test pour cette base
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break           # on a trouve -1 : n passe le test pour cette base
        else:
            return False        # aucun -1 rencontre : a est un temoin, n est compose
    return True                 # "probablement premier"


def _miller_rabin_defaut(n):
    """miller_rabin(n) avec le nombre de bases fixe NB_BASES_MR."""
    if n < 2:
        return False
    for p in PETITS_PREMIERS:   # elimination rapide des petits diviseurs
        if n == p:
            return True
        if n % p == 0:
            return False
    bases = list(BASES_DETERMINISTES)
    while len(bases) < NB_BASES_MR:
        bases.append(_ALEA_PREMIERS.randrange(2, n - 1))
    return miller_rabin(n, bases)


def generer_premier(bits, congru_3_mod_4=False):
    """Nombre premier aleatoire d'exactement `bits` bits (option : p = 3 mod 4)."""
    if bits < 3:
        raise ErreurGS("generer_premier : taille trop petite")
    while True:
        candidat = _ALEA_PREMIERS.getrandbits(bits) | (1 << (bits - 1)) | 1   # bit fort + impair
        if congru_3_mod_4:
            candidat |= 3                                                     # deux bits faibles = 11
        if miller_rabin(candidat):
            return candidat


TAILLE_FENETRE_CRIBLE = 1 << 16    # mesure : premiers < 50000 et fenetre 2^16 -> ~6 s en moyenne
                                   # pour 1024 bits, contre ~30 s avec premiers < 2000 et fenetre 4096


def generer_premier_sur(bits):
    """Renvoie (p, q) avec p = 2q + 1, p et q premiers, p d'exactement `bits` bits.

    Methode : on tire q0 aleatoire (bits-1 bits, impair) puis on examine q = q0 + 2k
    pour k dans une fenetre. Un crible elimine d'un coup les k pour lesquels q OU
    p = 2q + 1 est divisible par un petit premier s ; seuls les survivants subissent
    Miller-Rabin (d'abord une base pour aller vite, puis le test complet).
    """
    if bits < 4:
        raise ErreurGS("generer_premier_sur : taille trop petite")
    bits_q = bits - 1
    if bits_q <= 16:                       # petites tailles : recherche directe
        while True:
            q = _ALEA_PREMIERS.getrandbits(bits_q) | (1 << (bits_q - 1)) | 1
            if miller_rabin(q) and miller_rabin(2 * q + 1):
                return 2 * q + 1, q
    while True:
        q0 = _ALEA_PREMIERS.getrandbits(bits_q) | (1 << (bits_q - 1)) | 1
        crible = bytearray([1]) * TAILLE_FENETRE_CRIBLE   # crible[k] <-> q = q0 + 2k
        for s in PREMIERS_CRIBLE:
            r = q0 % s
            inv2 = (s + 1) // 2                           # inverse de 2 modulo s
            # q = q0 + 2k = 0 (mod s)        <=>  k = -r / 2         (mod s)
            k1 = (-r * inv2) % s
            crible[k1::s] = bytes(len(range(k1, TAILLE_FENETRE_CRIBLE, s)))
            # p = 2q + 1 = 2r + 4k + 1 = 0   <=>  k = -(2r + 1) / 4  (mod s)
            k2 = (-(2 * r + 1) * inv2 * inv2) % s
            crible[k2::s] = bytes(len(range(k2, TAILLE_FENETRE_CRIBLE, s)))
        for k in range(TAILLE_FENETRE_CRIBLE):
            if not crible[k]:
                continue
            q = q0 + 2 * k
            if q.bit_length() != bits_q:
                break
            if not miller_rabin(q, [2]):                  # filtre rapide sur q
                continue
            p = 2 * q + 1
            if not miller_rabin(p, [2]):                  # filtre rapide sur p
                continue
            if miller_rabin(q) and miller_rabin(p):       # confirmation complete
                return p, q


def jacobi(a, n):
    """Symbole de Jacobi (a/n) pour n impair > 0 ; vaut le symbole de Legendre si n premier.

    Pour p premier : (a/p) = 1 si a est un carre non nul modulo p, -1 sinon, 0 si p | a.
    Calcul sans exponentiation, par reciprocite quadratique (cout comparable a un pgcd).
    """
    if n <= 0 or n % 2 == 0:
        raise ErreurGS("jacobi : n doit etre impair et positif")
    a %= n
    resultat = 1
    while a != 0:
        while a % 2 == 0:                 # extraction des facteurs 2 : (2/n) = -1 ssi n = 3,5 mod 8
            a //= 2
            if n % 8 in (3, 5):
                resultat = -resultat
        a, n = n, a                       # reciprocite quadratique
        if a % 4 == 3 and n % 4 == 3:
            resultat = -resultat
        a %= n
    return resultat if n == 1 else 0


# =============================================================================
# BLOC 2 -- AES-GS-128 (chiffrement par bloc modifie)
# =============================================================================

POLY_GS = 0x11D      # x^8 + x^4 + x^3 + x^2 + 1   (l'AES standard utilise 0x11B)
POLY_AES = 0x11B     # utilise uniquement dans les tests (validation sur le vecteur FIPS-197)


def gf_mult(a, b, poly=POLY_GS):
    """Produit de deux octets dans GF(2^8) = GF(2)[x] / (poly).

    Methode 'du paysan russe' : pour chaque bit de b, on ajoute (XOR) a si le bit vaut 1,
    puis on multiplie a par x (decalage a gauche) en reduisant par le polynome si le
    degre atteint 8.
    """
    resultat = 0
    while b:
        if b & 1:
            resultat ^= a
        b >>= 1
        a <<= 1
        if a & 0x100:
            a ^= poly
    return resultat


def gf_inverse(a, poly=POLY_GS):
    """Inverse dans GF(2^8) avec la convention 0^-1 := 0.

    Le groupe multiplicatif GF(256)* a 255 elements donc a^255 = 1, d'ou a^-1 = a^254.
    """
    if a == 0:
        return 0
    resultat, base, e = 1, a, 254
    while e:
        if e & 1:
            resultat = gf_mult(resultat, base, poly)
        base = gf_mult(base, base, poly)
        e >>= 1
    return resultat


def rotl8(x, n):
    """Rotation circulaire a gauche d'un octet de n positions."""
    n %= 8
    return ((x << n) | (x >> (8 - n))) & 0xFF


def sbox_gs(x):
    """S-box du sujet : S(x) = rotl8(x^-1, 1) XOR 0x5A dans GF(2^8)/0x11D."""
    return rotl8(gf_inverse(x, POLY_GS), 1) ^ 0x5A


def sbox_aes_standard(x):
    """S-box de l'AES FIPS-197 (corps 0x11B, transformation affine) -- tests uniquement."""
    b = gf_inverse(x, POLY_AES)
    return b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63


def inverser_matrice_gf(matrice, poly=POLY_GS):
    """Inverse d'une matrice carree a coefficients dans GF(2^8) (pivot de Gauss-Jordan).

    Les coefficients de InvMixColumns (14, 11, 13, 9 dans l'AES) dependent a priori du
    corps : on ne les recopie donc pas, on les RECALCULE dans GF(2^8)/0x11D. Le calcul
    redonne 14, 11, 13, 9 : aucun des produits intervenant dans la verification
    M * M^-1 = I ne depasse le degre 7, donc la reduction par le polynome n'intervient pas.
    """
    n = len(matrice)
    a = [list(ligne) + [1 if i == j else 0 for j in range(n)] for i, ligne in enumerate(matrice)]
    for col in range(n):
        pivot = next((l for l in range(col, n) if a[l][col] != 0), None)
        if pivot is None:
            raise ErreurGS("matrice non inversible dans GF(2^8)")
        a[col], a[pivot] = a[pivot], a[col]
        inv = gf_inverse(a[col][col], poly)
        a[col] = [gf_mult(v, inv, poly) for v in a[col]]            # pivot ramene a 1
        for l in range(n):
            if l != col and a[l][col] != 0:                           # elimination
                f = a[l][col]
                a[l] = [v ^ gf_mult(f, w, poly) for v, w in zip(a[l], a[col])]
    return [ligne[n:] for ligne in a]


MATRICE_MIXCOLUMNS = [[2, 3, 1, 1],
                      [1, 2, 3, 1],
                      [1, 1, 2, 3],
                      [3, 1, 1, 2]]


def _xor_octets(x, y):
    return bytes(a ^ b for a, b in zip(x, y))


class AES128:
    """Chiffrement par bloc de type AES-128, parametre par (corps, S-box, decalages ShiftRows).

    Les parametres par defaut donnent AES-GS-128 du sujet. Avec (0x11B, S-box FIPS,
    decalages 0,1,2,3) on retrouve l'AES standard : cela permet de VALIDER la structure
    (tournees, MixColumns, cadencement) sur le vecteur officiel FIPS-197 (cf. tests).

    Etat : liste de 16 octets ; l'octet i du bloc est en ligne i % 4, colonne i // 4,
    c'est-a-dire que l'indice i de la liste vaut  ligne + 4 * colonne  (colonne par colonne).
    """

    def __init__(self, poly=POLY_GS, fonction_sbox=sbox_gs, decalages=(1, 2, 3, 0)):
        self.poly = poly
        # --- S-box et son inverse (tables de 256 valeurs) ---
        self.SBOX = [fonction_sbox(x) for x in range(256)]
        if sorted(self.SBOX) != list(range(256)):
            raise ErreurGS("la S-box n'est pas une permutation de 0..255")
        self.INV_SBOX = [0] * 256
        for x, y in enumerate(self.SBOX):
            self.INV_SBOX[y] = x
        # --- Rcon[i] = x^i dans le corps (i = 0..9) ---
        self.RCON = []
        r = 1
        for _ in range(10):
            self.RCON.append(r)
            r = gf_mult(r, 2, poly)
        # --- ShiftRows sous forme de permutation d'indices ---
        # La ligne l est tournee a gauche de decalages[l] : le nouvel octet (l, c) est
        # l'ancien octet (l, c + decalage).   nouvel_etat[i] = ancien_etat[PERM[i]]
        self.decalages = tuple(decalages)
        self.PERM = [0] * 16
        for c in range(4):
            for l in range(4):
                self.PERM[l + 4 * c] = l + 4 * ((c + decalages[l]) % 4)
        self.INV_PERM = [0] * 16
        for i, j in enumerate(self.PERM):
            self.INV_PERM[j] = i
        # --- MixColumns et son inverse (recalcule dans le corps choisi) ---
        self.MATRICE_INV_MIX = inverser_matrice_gf(MATRICE_MIXCOLUMNS, poly)
        coefficients = {2, 3} | {c for ligne in self.MATRICE_INV_MIX for c in ligne}
        self.MUL = {c: [gf_mult(x, c, poly) for x in range(256)] for c in coefficients}

    # ---------------------------------------------------------------- cadencement
    def expansion_cle(self, cle):
        """Cadencement AES-128 : 16 octets -> 11 sous-cles de 16 octets (44 mots de 4 octets)."""
        if len(cle) != 16:
            raise ErreurGS("AES-GS-128 : la cle doit faire 16 octets")
        mots = [list(cle[4 * i:4 * i + 4]) for i in range(4)]
        for i in range(4, 44):
            temp = list(mots[i - 1])
            if i % 4 == 0:
                temp = temp[1:] + temp[:1]                 # RotWord : [a0,a1,a2,a3] -> [a1,a2,a3,a0]
                temp = [self.SBOX[b] for b in temp]        # SubWord : S-box sur chaque octet
                temp[0] ^= self.RCON[i // 4 - 1]           # ajout de la constante de tournee
            mots.append([mots[i - 4][j] ^ temp[j] for j in range(4)])
        # sous-cle t = mots 4t..4t+3 mis bout a bout (= 4 colonnes de l'etat)
        return [mots[4 * t] + mots[4 * t + 1] + mots[4 * t + 2] + mots[4 * t + 3] for t in range(11)]

    # ---------------------------------------------------------------- operations de tournee
    def _mix_columns(self, s):
        """MixColumns : chaque colonne est multipliee par la matrice [[2,3,1,1],...] du corps."""
        m2, m3 = self.MUL[2], self.MUL[3]
        sortie = [0] * 16
        for c in (0, 4, 8, 12):
            a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
            sortie[c] = m2[a0] ^ m3[a1] ^ a2 ^ a3
            sortie[c + 1] = a0 ^ m2[a1] ^ m3[a2] ^ a3
            sortie[c + 2] = a0 ^ a1 ^ m2[a2] ^ m3[a3]
            sortie[c + 3] = m3[a0] ^ a1 ^ a2 ^ m2[a3]
        return sortie

    def _inv_mix_columns(self, s):
        """InvMixColumns : produit par la matrice inverse (calculee dans le corps)."""
        m = self.MATRICE_INV_MIX
        sortie = [0] * 16
        for c in (0, 4, 8, 12):
            colonne = s[c:c + 4]
            for l in range(4):
                v = 0
                for j in range(4):
                    v ^= self.MUL[m[l][j]][colonne[j]]
                sortie[c + l] = v
        return sortie

    # ---------------------------------------------------------------- un bloc
    def chiffrer_bloc_sous_cles(self, sous_cles, bloc):
        """Chiffre 16 octets avec des sous-cles deja calculees.

        AddRoundKey ; 9 x (SubBytes, ShiftRows, MixColumns, AddRoundKey) ;
        tournee finale (SubBytes, ShiftRows, AddRoundKey) sans MixColumns.
        """
        if len(bloc) != 16:
            raise ErreurGS("AES-GS-128 : le bloc doit faire 16 octets")
        s = [b ^ k for b, k in zip(bloc, sous_cles[0])]               # AddRoundKey initial
        for t in range(1, 11):
            s = [self.SBOX[s[i]] for i in self.PERM]                   # SubBytes + ShiftRows
            if t != 10:
                s = self._mix_columns(s)                               # MixColumns (sauf tournee 10)
            s = [b ^ k for b, k in zip(s, sous_cles[t])]               # AddRoundKey
        return bytes(s)

    def dechiffrer_bloc_sous_cles(self, sous_cles, bloc):
        """Dechiffrement complet (bonus) : operations inverses dans l'ordre inverse."""
        if len(bloc) != 16:
            raise ErreurGS("AES-GS-128 : le bloc doit faire 16 octets")
        s = [b ^ k for b, k in zip(bloc, sous_cles[10])]
        for t in range(9, -1, -1):
            s = [self.INV_SBOX[s[i]] for i in self.INV_PERM]           # InvShiftRows + InvSubBytes
            s = [b ^ k for b, k in zip(s, sous_cles[t])]               # AddRoundKey
            if t != 0:
                s = self._inv_mix_columns(s)                           # InvMixColumns
        return bytes(s)

    def chiffrer_bloc(self, cle, bloc):
        return self.chiffrer_bloc_sous_cles(self.expansion_cle(cle), bloc)

    def dechiffrer_bloc(self, cle, bloc):
        return self.dechiffrer_bloc_sous_cles(self.expansion_cle(cle), bloc)

    # ---------------------------------------------------------------- modes
    def ctr(self, cle, nonce, donnees):
        """Mode CTR (chiffrement = dechiffrement) : flux_i = E_k(nonce_8 || compteur_64), i = 0,1,..."""
        if len(nonce) != 8:
            raise ErreurGS("CTR : le nonce doit faire 8 octets")
        sous_cles = self.expansion_cle(cle)
        sortie = bytearray()
        for i in range(0, len(donnees), 16):
            flux = self.chiffrer_bloc_sous_cles(sous_cles, nonce + entier_vers_octets(i // 16, 8))
            sortie += _xor_octets(donnees[i:i + 16], flux)   # le dernier bloc peut etre partiel
        return bytes(sortie)

    def ecb_chiffrer(self, cle, donnees):
        """Mode ECB (uniquement pour la demonstration pedagogique de ses defauts)."""
        sous_cles = self.expansion_cle(cle)
        donnees = bourrage_pkcs7(donnees)
        return b"".join(self.chiffrer_bloc_sous_cles(sous_cles, donnees[i:i + 16])
                        for i in range(0, len(donnees), 16))

    def cbc_chiffrer(self, cle, iv, donnees):
        """Mode CBC (bonus) : C_i = E_k(P_i XOR C_{i-1}), C_{-1} = IV, bourrage PKCS#7."""
        if len(iv) != 16:
            raise ErreurGS("CBC : l'IV doit faire 16 octets")
        sous_cles = self.expansion_cle(cle)
        donnees = bourrage_pkcs7(donnees)
        precedent, sortie = iv, bytearray()
        for i in range(0, len(donnees), 16):
            precedent = self.chiffrer_bloc_sous_cles(sous_cles, _xor_octets(donnees[i:i + 16], precedent))
            sortie += precedent
        return bytes(sortie)

    def cbc_dechiffrer(self, cle, iv, chiffre):
        """Mode CBC inverse : P_i = D_k(C_i) XOR C_{i-1}, puis retrait du bourrage."""
        if len(iv) != 16 or len(chiffre) % 16 != 0 or not chiffre:
            raise ErreurGS("CBC : longueur de chiffre invalide")
        sous_cles = self.expansion_cle(cle)
        precedent, sortie = iv, bytearray()
        for i in range(0, len(chiffre), 16):
            bloc = chiffre[i:i + 16]
            sortie += _xor_octets(self.dechiffrer_bloc_sous_cles(sous_cles, bloc), precedent)
            precedent = bloc
        return retirer_bourrage_pkcs7(bytes(sortie))


def bourrage_pkcs7(donnees, taille_bloc=16):
    """Ajoute n octets de valeur n (1 <= n <= 16) pour atteindre un multiple de 16."""
    n = taille_bloc - len(donnees) % taille_bloc
    return donnees + bytes([n]) * n


def retirer_bourrage_pkcs7(donnees, taille_bloc=16):
    n = donnees[-1] if donnees else 0
    if not 1 <= n <= taille_bloc or donnees[-n:] != bytes([n]) * n:
        raise ErreurGS("bourrage PKCS#7 invalide")
    return donnees[:-n]


AES_GS = AES128()          # instance unique d'AES-GS-128 utilisee par tout le projet


def aes_gs_ctr(cle, nonce, donnees):
    """Raccourci : AES-GS-128 en mode CTR."""
    return AES_GS.ctr(cle, nonce, donnees)


# =============================================================================
# BLOC 3 -- HASH-GS-128 (Matyas-Meyer-Oseas) et HMAC-GS (bonus)
# =============================================================================

IV_HASH = b"GS15-Hash-128-v1"     # 16 octets
TAILLE_HASH = 16


def bourrage_md(message):
    """Bourrage 'MD strengthening' : 0x80, des zeros, puis la longueur en bits sur 8 octets.

    Le total est un multiple de 16. Si le message est deja aligne, un bloc entier est ajoute
    (car il faut toujours au moins 1 + 8 = 9 octets de bourrage).
    """
    nb_zeros = (-(len(message) + 9)) % 16
    longueur_bits = (8 * len(message)) % (1 << 64)
    return b"\x80" + b"\x00" * nb_zeros + entier_vers_octets(longueur_bits, 8)


def hash_gs(message):
    """HASH-GS-128 : H_0 = IV, H_i = E_{H_{i-1}}(M_i) XOR M_i ; empreinte = dernier H_i (16 octets).

    L'etat chaine H_{i-1} sert de CLE AES et le bloc de message M_i de texte clair :
    c'est la construction Matyas-Meyer-Oseas, iteree a la Merkle-Damgard.
    """
    if isinstance(message, str):
        message = message.encode("utf-8")
    donnees = bytes(message) + bourrage_md(message)
    h = IV_HASH
    for i in range(0, len(donnees), 16):
        bloc = donnees[i:i + 16]
        h = _xor_octets(AES_GS.chiffrer_bloc(h, bloc), bloc)
    return h


H = hash_gs


def hash_gs_hex(message):
    return hash_gs(message).hex()


def hmac_gs(cle, message):
    """HMAC-GS (bonus) : H((K' xor opad) || H((K' xor ipad) || m)), taille de bloc 16 octets."""
    if len(cle) > 16:
        cle = hash_gs(cle)
    cle = cle + b"\x00" * (16 - len(cle))
    ipad = bytes(b ^ 0x36 for b in cle)
    opad = bytes(b ^ 0x5C for b in cle)
    return hash_gs(opad + hash_gs(ipad + message))


def egalite_temps_constant(x, y):
    """Comparaison de deux chaines d'octets sans sortie anticipee (evite les attaques temporelles)."""
    if len(x) != len(y):
        return False
    difference = 0
    for a, b in zip(x, y):
        difference |= a ^ b
    return difference == 0


# =============================================================================
# BLOC 4 -- KDF-GS et DRBG-GS
# =============================================================================

def kdf_gs(graine, longueur):
    """KDF-GS (type MGF1) : H(graine || 0_32) || H(graine || 1_32) || ... tronque a `longueur` octets."""
    sortie = bytearray()
    compteur = 0
    while len(sortie) < longueur:
        sortie += hash_gs(graine + entier_vers_octets(compteur, 4))
        compteur += 1
    return bytes(sortie[:longueur])


def generer_module_blum(bits):
    """Entier de Blum n = p*q avec p = q = 3 (mod 4), p != q, de `bits` bits environ."""
    p = generer_premier(bits // 2, congru_3_mod_4=True)
    while True:
        q = generer_premier(bits - bits // 2, congru_3_mod_4=True)
        if q != p:
            return p * q, p, q


PERIODE_RESEED = 1 << 16       # re-seed toutes les 2^16 sorties


class DRBGGS:
    """DRBG-GS : Blum-Blum-Shub MODIFIE (sortie = 8 bits de poids faible au lieu d'1 bit).

    * module n = p*q entier de Blum (public, p et q secrets ou oublies) ;
    * semence : s_0 = H(nonce) mod n ;
    * a chaque appel : s <- s^2 mod n, sortie = s & 0xFF ;
    * re-seed automatique toutes les PERIODE_RESEED sorties avec un nonce frais ;
    * compteurs traces : nb_sorties (total), nb_reseed, et un journal des evenements.
    """

    def __init__(self, n=None, nonce=None, bits_module=256, source_entropie=os.urandom):
        if n is None:
            n, _, _ = generer_module_blum(bits_module)
        self.n = n
        self.source_entropie = source_entropie
        self.nb_sorties = 0
        self.nb_reseed = 0
        self.journal = []
        self._semer(nonce if nonce is not None else source_entropie(32))

    def _semer(self, nonce):
        s = octets_vers_entier(hash_gs(nonce)) % self.n
        while s < 2 or pgcd(s, self.n) != 1:          # cas degeneres (probabilite negligeable)
            nonce = nonce + b"\x00"
            s = octets_vers_entier(hash_gs(nonce)) % self.n
        self.etat = s
        self.sorties_depuis_semence = 0
        self.journal.append(("semence", self.nb_sorties))

    def reseed(self, nonce=None):
        """Re-ensemencement (nonce frais tire de la source d'entropie si non fourni)."""
        self.nb_reseed += 1
        self._semer(nonce if nonce is not None else self.source_entropie(32))

    def octet(self):
        """Un octet pseudo-aleatoire : s <- s^2 mod n, on sort l'octet de poids faible."""
        if self.sorties_depuis_semence >= PERIODE_RESEED:
            self.reseed()
        self.etat = (self.etat * self.etat) % self.n
        self.nb_sorties += 1
        self.sorties_depuis_semence += 1
        return self.etat & 0xFF

    def octets(self, longueur):
        return bytes(self.octet() for _ in range(longueur))

    def entier_aleatoire(self, a, b):
        """Entier uniforme dans [a, b] par tirage-rejet (aucun biais modulo)."""
        if b < a:
            raise ErreurGS("entier_aleatoire : intervalle vide")
        etendue = b - a + 1
        nb_bits = etendue.bit_length()
        nb_octets = (nb_bits + 7) // 8
        while True:
            v = octets_vers_entier(self.octets(nb_octets)) >> (8 * nb_octets - nb_bits)
            if v < etendue:
                return a + v

    def etat_compteurs(self):
        return {"nb_sorties": self.nb_sorties, "nb_reseed": self.nb_reseed,
                "sorties_depuis_semence": self.sorties_depuis_semence}


# =============================================================================
# BLOC 5 -- ElGamal-GS exponentiel homomorphe, BSGS, Chaum-Pedersen (bonus)
# =============================================================================

class Domaine:
    """Domaine public (p, q, g) commun a ElGamal-GS et DSA-GS : p = 2q + 1, g d'ordre q."""

    def __init__(self, p, q, g):
        self.p, self.q, self.g = p, q, g
        self.taille_p = taille_octets(p)
        self.taille_q = taille_octets(q)

    def __repr__(self):
        return "Domaine(p=%d bits, q=%d bits)" % (self.p.bit_length(), self.q.bit_length())


def generer_generateur(p, q, drbg):
    """g = h^2 mod p pour h aleatoire : tout carre != 1 est d'ordre exactement q (q premier)."""
    while True:
        h = drbg.entier_aleatoire(2, p - 2)
        g = expmod(h, 2, p)
        if g != 1:
            return g


def generer_domaine(bits, drbg):
    p, q = generer_premier_sur(bits)
    return Domaine(p, q, generer_generateur(p, q, drbg))


def verifier_domaine(dom):
    """Controle complet des parametres publics (utilise par l'audit). Renvoie (ok, message)."""
    if dom.p != 2 * dom.q + 1:
        return False, "p != 2q + 1"
    if not miller_rabin(dom.q):
        return False, "q n'est pas premier"
    if not miller_rabin(dom.p):
        return False, "p n'est pas premier"
    if not 1 < dom.g < dom.p or expmod(dom.g, dom.q, dom.p) != 1:
        return False, "g n'est pas d'ordre q"
    return True, "p = 2q + 1 premier sur (%d bits), g d'ordre q" % dom.p.bit_length()


def est_dans_sous_groupe(a, dom):
    """a appartient-il au sous-groupe G_q des carres de Z_p* ?

    Pour p premier sur, G_q = {carres non nuls} et le critere d'Euler donne
    a^q = (a/p) (symbole de Legendre) : on calcule donc simplement jacobi(a, p) == 1.
    """
    return isinstance(a, int) and 1 <= a < dom.p and jacobi(a, dom.p) == 1


def elgamal_generer_cles(dom, drbg):
    """Cle ElGamal : x dans [2, q-1] secret, h = g^x mod p public."""
    x = drbg.entier_aleatoire(2, dom.q - 1)
    return x, expmod(dom.g, x, dom.p)


def elgamal_chiffrer(dom, h, v, drbg=None, r=None):
    """ElGamal exponentiel : (a, b) = (g^r, g^v * h^r) mod p, r dans [1, q-1] tire par le DRBG."""
    if r is None:
        r = drbg.entier_aleatoire(1, dom.q - 1)
    a = expmod(dom.g, r, dom.p)
    b = (expmod(dom.g, v, dom.p) * expmod(h, r, dom.p)) % dom.p
    return a, b


def elgamal_produit(chiffres, dom):
    """Produit composante par composante : (prod a_i, prod b_i) chiffre la SOMME des v_i."""
    A, B = 1, 1
    for a, b in chiffres:
        A = (A * a) % dom.p
        B = (B * b) % dom.p
    return A, B


def elgamal_dechiffrer_exposant(dom, x, A, B):
    """c = B * A^(-x) mod p = g^T. On calcule A^(-x) = A^(q - x) car A est d'ordre q."""
    return (B * expmod(A, (dom.q - x) % dom.q, dom.p)) % dom.p


def bsgs(g, c, p, borne):
    """Logarithme discret borne : trouve T dans [0, borne] tel que g^T = c (mod p).

    Pas de bebe : table {g^j : j} pour j < m, avec m = ceil(sqrt(borne + 1)).
    Pas de geant : on teste c * (g^-m)^i pour i = 0..m-1 ; si c*g^(-im) = g^j alors T = i*m + j.
    Cout : O(sqrt(N)) multiplications et memoire, au lieu de O(N) pour la force brute.
    """
    m = 1
    while m * m < borne + 1:
        m += 1
    table = {}
    valeur = 1
    for j in range(m):                       # pas de bebe
        table.setdefault(valeur, j)
        valeur = (valeur * g) % p
    facteur = inverse_mod(expmod(g, m, p), p)   # g^(-m)
    gamma = c % p
    for i in range(m):                       # pas de geant
        if gamma in table:
            T = i * m + table[gamma]
            if T <= borne:
                return T
        gamma = (gamma * facteur) % p
    raise ErreurGS("BSGS : aucun T dans [0, %d] tel que g^T = c (chiffre non atteignable)" % borne)


def _defi_chaum_pedersen(dom, elements):
    """Defi non interactif (Fiat-Shamir) : c = H("CP-GS15" || elements) mod q."""
    donnees = b"CP-GS15" + b"".join(entier_vers_octets(e, dom.taille_p) for e in elements)
    return octets_vers_entier(hash_gs(donnees)) % dom.q


def cp_prouver(dom, x, h_x, A, drbg):
    """Dechiffrement partiel d = A^x + preuve que log_g(h_x) = log_A(d) (= x), sans reveler x.

    Engagement a1 = g^w, a2 = A^w ; defi c = H(g, h_x, A, d, a1, a2) ; reponse z = w + c*x mod q.
    """
    d = expmod(A, x, dom.p)
    w = drbg.entier_aleatoire(1, dom.q - 1)
    a1, a2 = expmod(dom.g, w, dom.p), expmod(A, w, dom.p)
    c = _defi_chaum_pedersen(dom, [dom.g, h_x, A, d, a1, a2])
    z = (w + c * x) % dom.q
    return d, {"a1": a1, "a2": a2, "z": z}


def cp_verifier(dom, h_x, A, d, preuve):
    """Verifie g^z = a1 * h_x^c  et  A^z = a2 * d^c  (mod p)."""
    try:
        a1, a2, z = preuve["a1"], preuve["a2"], preuve["z"]
    except (KeyError, TypeError):
        return False
    for v in (a1, a2, d, A):
        if not est_dans_sous_groupe(v, dom):
            return False
    if not isinstance(z, int) or not 0 <= z < dom.q:
        return False
    c = _defi_chaum_pedersen(dom, [dom.g, h_x, A, d, a1, a2])
    ok1 = expmod(dom.g, z, dom.p) == (a1 * expmod(h_x, c, dom.p)) % dom.p
    ok2 = expmod(A, z, dom.p) == (a2 * expmod(d, c, dom.p)) % dom.p
    return ok1 and ok2


# =============================================================================
# BLOC 6 -- RABIN-GS (transport de cle)
# =============================================================================

REDONDANCE_RABIN = b"\xB7" * 8


def rabin_generer_cles(bits_n):
    """Cle Rabin : n = p*q public, (p, q) secrets avec p = q = 3 (mod 4)."""
    n, p, q = generer_module_blum(bits_n)
    return n, p, q


def rabin_racines(c, p, q):
    """Les 4 racines carrees de c modulo n = pq, via le theoreme des restes chinois.

    Comme p = 3 (mod 4) : m_p = c^((p+1)/4) mod p verifie m_p^2 = c (mod p) si c est un carre.
    Bezout : yp*p + yq*q = 1. Alors r = yp*p*m_q + yq*q*m_p vaut m_p mod p et m_q mod q.
    Les 4 racines sont (+/- m_p, +/- m_q) recombinees : r1, n - r1, r3, n - r3.
    """
    n = p * q
    mp = expmod(c, (p + 1) // 4, p)
    mq = expmod(c, (q + 1) // 4, q)
    _, yp, yq = bezout(p, q)
    r1 = (yp * p * mq + yq * q * mp) % n
    r3 = (yp * p * mq - yq * q * mp) % n
    return [r1, n - r1, r3, n - r3]


def rabin_envelopper(cle, n):
    """Enveloppe d'une cle de 16 octets : M = 0xB7 x 8 || K (24 octets), c = M^2 mod n."""
    if len(cle) != 16:
        raise ErreurGS("Rabin-GS : la cle a envelopper doit faire 16 octets")
    M = octets_vers_entier(REDONDANCE_RABIN + cle)
    if M >= n:
        raise ErreurGS("Rabin-GS : module trop petit")
    return (M * M) % n


def rabin_ouvrir(c, p, q):
    """Ouverture : parmi les 4 racines, garde l'unique M dont les 8 octets de tete valent 0xB7."""
    n = p * q
    if not isinstance(c, int) or not 0 <= c < n:
        raise ErreurGS("Rabin-GS : enveloppe hors de [0, n)")
    candidats = []
    for r in rabin_racines(c, p, q):
        if (r * r) % n != c:
            raise ErreurGS("Rabin-GS : l'enveloppe n'est pas un carre modulo n")
        if r < (1 << 192) and entier_vers_octets(r, 24)[:8] == REDONDANCE_RABIN:
            candidats.append(entier_vers_octets(r, 24)[8:])
    if len(set(candidats)) != 1:
        raise ErreurGS("Rabin-GS : redondance 0xB7 introuvable (enveloppe invalide)")
    return candidats[0]


# =============================================================================
# BLOC 7 -- DSA-GS (signature a nonce deterministe)
# =============================================================================

def dsa_generer_cles(dom, drbg):
    """Cle DSA : x dans [2, q-1] secret, y = g^x mod p public."""
    x = drbg.entier_aleatoire(2, dom.q - 1)
    return x, expmod(dom.g, x, dom.p)


def dsa_hacher(dom, message):
    """e = H(m) mod q."""
    return octets_vers_entier(hash_gs(message)) % dom.q


def dsa_nonce(dom, x, message, compteur):
    """Nonce deterministe : k = kdf(x_octets || H(m) || compteur_32, L) mod (q-1) + 1.

    L = taille(q) + 8 octets : 64 bits de plus que q rendent le biais du 'mod' negligeable.
    """
    graine = entier_vers_octets(x, dom.taille_q) + hash_gs(message) + entier_vers_octets(compteur, 4)
    return octets_vers_entier(kdf_gs(graine, dom.taille_q + 8)) % (dom.q - 1) + 1


def dsa_signer_avec_k(dom, x, e, k):
    """Signature 'bas niveau' avec un k impose (pour les tests a la main et le labo L1).

    r = (g^k mod p) mod q ; s = k^-1 (e + x r) mod q. Renvoie None si r ou s est nul.
    """
    r = expmod(dom.g, k, dom.p) % dom.q
    if r == 0:
        return None
    s = (inverse_mod(k, dom.q) * (e + x * r)) % dom.q
    if s == 0:
        return None
    return r, s


def dsa_signer(dom, x, message):
    """Signature DSA-GS : nonce deterministe, compteur incremente en cas de rejet."""
    e = dsa_hacher(dom, message)
    compteur = 0
    while True:
        k = dsa_nonce(dom, x, message, compteur)
        if pgcd(k, dom.q) == 1:
            signature = dsa_signer_avec_k(dom, x, e, k)
            if signature is not None:
                return signature
        compteur += 1


def dsa_verifier_e(dom, y, e, signature):
    """Verification a partir du hache e : 0 < r, s < q ; w = s^-1 ; v = (g^(ew) y^(rw) mod p) mod q."""
    try:
        r, s = signature
    except (TypeError, ValueError):
        return False
    if not (isinstance(r, int) and isinstance(s, int)):
        return False
    if not (0 < r < dom.q and 0 < s < dom.q):
        return False
    if not est_dans_sous_groupe(y, dom):
        return False
    w = inverse_mod(s, dom.q)
    u1 = (e * w) % dom.q
    u2 = (r * w) % dom.q
    v = ((expmod(dom.g, u1, dom.p) * expmod(y, u2, dom.p)) % dom.p) % dom.q
    return v == r


def dsa_verifier(dom, y, message, signature):
    return dsa_verifier_e(dom, y, dsa_hacher(dom, message), signature)
