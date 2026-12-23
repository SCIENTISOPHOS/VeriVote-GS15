"""
BLOC 2 - AES-GS-128 : chiffrement par bloc (clé et bloc de 16 octets).

C'est l'AES avec trois modifications imposées par le sujet :
  1. le corps GF(2^8) est défini par le polynôme 0x11D (0x11B dans l'AES) ;
  2. la S-box vaut S(x) = rotl8(x^-1, 1) XOR 0x5A ;
  3. ShiftRows décale les lignes de 1, 2, 3, 0 positions (0, 1, 2, 3 dans l'AES).

L'état est une liste de 16 octets rangée colonne par colonne : l'octet numéro i est
à la ligne i % 4 et à la colonne i // 4, donc (ligne, colonne) -> ligne + 4*colonne.
"""

from blocs.bloc1_arithmetique import ErreurGS, entier_vers_octets

POLY_GS = 0x11D                     # x^8 + x^4 + x^3 + x^2 + 1
POLY_AES = 0x11B                    # AES officiel, utilisé seulement dans les tests


# ---------------------------------------------------------------------------
# Calculs dans le corps GF(2^8)
# ---------------------------------------------------------------------------

def gf_mult(a, b, poly=POLY_GS):
    """Produit de deux octets dans GF(2^8)."""
    resultat = 0
    while b != 0:
        if b & 1:                   # le bit courant de b vaut 1 : on "ajoute" a
            resultat = resultat ^ a
        a = a << 1                  # a devient a * x
        if a & 0x100:               # degré 8 atteint : on réduit par le polynôme
            a = a ^ poly
        b = b >> 1
    return resultat


def gf_inverse(a, poly=POLY_GS):
    """Inverse d'un octet : a^254, car a^255 = 1. Par convention, 0 -> 0."""
    resultat = 1
    for _ in range(254):
        resultat = gf_mult(resultat, a, poly)
    return resultat


def rotl8(x, n):
    """Rotation d'un octet de n positions vers la gauche."""
    return ((x << n) | (x >> (8 - n))) & 0xFF


def sbox_gs(x):
    """La S-box du sujet."""
    return rotl8(gf_inverse(x, POLY_GS), 1) ^ 0x5A


def sbox_aes(x):
    """La S-box de l'AES officiel (seulement pour valider notre code)."""
    b = gf_inverse(x, POLY_AES)
    return b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63


# ---------------------------------------------------------------------------
# Le chiffrement d'un bloc
# ---------------------------------------------------------------------------

def xor_octets(x, y):
    """XOR octet par octet (s'arrête à la plus courte des deux chaînes)."""
    return bytes([a ^ b for a, b in zip(x, y)])


class AES:
    """Un AES-128 dont on choisit le corps, la S-box et les décalages.

    AES()                                       -> AES-GS-128, celui du sujet
    AES(POLY_AES, sbox_aes, (0, 1, 2, 3))       -> AES officiel

    Pouvoir retrouver l'AES officiel permet de tester toute la structure du code
    avec le vecteur de test publié dans la norme FIPS-197.
    """

    def __init__(self, poly=POLY_GS, sbox=sbox_gs, decalages=(1, 2, 3, 0)):
        # Tables précalculées une seule fois : chiffrer = lire dans ces tables
        self.SBOX = [sbox(x) for x in range(256)]
        if sorted(self.SBOX) != list(range(256)):
            raise ErreurGS("la S-box n'est pas une permutation de 0..255")
        self.INV_SBOX = [self.SBOX.index(y) for y in range(256)]

        # RCON : 1, x, x^2, ..., x^9 dans le corps
        self.RCON = [1]
        while len(self.RCON) < 10:
            self.RCON.append(gf_mult(self.RCON[-1], 2, poly))

        # ShiftRows : la case i reçoit l'ancienne case DECALAGE[i]
        self.DECALAGE = [i % 4 + 4 * ((i // 4 + decalages[i % 4]) % 4) for i in range(16)]
        self.INV_DECALAGE = [self.DECALAGE.index(i) for i in range(16)]

        # MULT[c][x] = c * x, pour les coefficients de MixColumns et de son inverse
        self.MULT = {c: [gf_mult(c, x, poly) for x in range(256)]
                     for c in (1, 2, 3, 9, 11, 13, 14)}

    # ----- cadencement de clé ------------------------------------------------

    def sous_cles(self, cle):
        """Étend la clé de 16 octets en 11 sous-clés de 16 octets."""
        if len(cle) != 16:
            raise ErreurGS("AES : la clé doit faire 16 octets")
        mots = [list(cle[i:i + 4]) for i in range(0, 16, 4)]        # 4 mots de 4 octets
        for i in range(4, 44):
            mot = mots[i - 1]
            if i % 4 == 0:
                mot = mot[1:] + mot[:1]                             # RotWord
                mot = [self.SBOX[octet] for octet in mot]           # SubWord
                mot[0] = mot[0] ^ self.RCON[i // 4 - 1]             # Rcon
            mots.append([a ^ b for a, b in zip(mots[i - 4], mot)])
        return [mots[i] + mots[i + 1] + mots[i + 2] + mots[i + 3] for i in range(0, 44, 4)]

    # ----- les quatre opérations d'une tournée ---------------------------------

    def add_round_key(self, etat, sous_cle):
        return [a ^ b for a, b in zip(etat, sous_cle)]

    def sub_bytes(self, etat):
        return [self.SBOX[octet] for octet in etat]

    def shift_rows(self, etat):
        return [etat[i] for i in self.DECALAGE]

    def mix_columns(self, etat, coefficients=(2, 3, 1, 1)):
        """Multiplie chaque colonne par la matrice circulante de première ligne donnée."""
        m0, m1, m2, m3 = [self.MULT[c] for c in coefficients]
        sortie = []
        for i in range(0, 16, 4):
            a, b, c, d = etat[i:i + 4]                              # une colonne
            sortie += [m0[a] ^ m1[b] ^ m2[c] ^ m3[d],
                       m3[a] ^ m0[b] ^ m1[c] ^ m2[d],
                       m2[a] ^ m3[b] ^ m0[c] ^ m1[d],
                       m1[a] ^ m2[b] ^ m3[c] ^ m0[d]]
        return sortie

    # ----- un bloc ---------------------------------------------------------------

    def chiffrer_bloc(self, sous_cles, bloc):
        """Chiffre 16 octets (les sous-clés viennent de self.sous_cles(cle))."""
        if len(bloc) != 16:
            raise ErreurGS("AES : le bloc doit faire 16 octets")
        etat = self.add_round_key(bloc, sous_cles[0])
        for tour in range(1, 10):                                   # tournées 1 à 9
            etat = self.sub_bytes(etat)
            etat = self.shift_rows(etat)
            etat = self.mix_columns(etat)
            etat = self.add_round_key(etat, sous_cles[tour])
        etat = self.sub_bytes(etat)                                 # tournée 10 :
        etat = self.shift_rows(etat)                                # pas de MixColumns
        etat = self.add_round_key(etat, sous_cles[10])
        return bytes(etat)

    def dechiffrer_bloc(self, sous_cles, bloc):
        """Bonus : les opérations inverses, dans l'ordre inverse."""
        if len(bloc) != 16:
            raise ErreurGS("AES : le bloc doit faire 16 octets")
        etat = self.add_round_key(bloc, sous_cles[10])
        for tour in range(9, -1, -1):
            etat = [etat[i] for i in self.INV_DECALAGE]             # InvShiftRows
            etat = [self.INV_SBOX[octet] for octet in etat]         # InvSubBytes
            etat = self.add_round_key(etat, sous_cles[tour])
            if tour != 0:
                etat = self.mix_columns(etat, (14, 11, 13, 9))      # InvMixColumns
        return bytes(etat)


AES_GS = AES()                      # l'unique instance utilisée par le projet


# ---------------------------------------------------------------------------
# Modes opératoires : chiffrer plus de 16 octets
# ---------------------------------------------------------------------------

def aes_ctr(cle, nonce, donnees):
    """Mode CTR (obligatoire). La même fonction chiffre et déchiffre."""
    if len(nonce) != 8:
        raise ErreurGS("CTR : le nonce doit faire 8 octets")
    sous_cles = AES_GS.sous_cles(cle)
    sortie = []
    for compteur, debut in enumerate(range(0, len(donnees), 16)):
        flux = AES_GS.chiffrer_bloc(sous_cles, nonce + entier_vers_octets(compteur, 8))
        sortie.append(xor_octets(donnees[debut:debut + 16], flux))
    return b"".join(sortie)


def ajouter_bourrage(donnees):
    """Bourrage PKCS#7 : on ajoute n octets de valeur n, avec n entre 1 et 16."""
    n = 16 - len(donnees) % 16
    return donnees + bytes([n]) * n


def retirer_bourrage(donnees):
    n = donnees[-1] if donnees else 0
    if not 1 <= n <= 16 or donnees[-n:] != bytes([n]) * n:
        raise ErreurGS("bourrage incorrect")
    return donnees[:-n]


def aes_ecb(cle, donnees):
    """Mode ECB : chaque bloc est chiffré seul. À NE PAS UTILISER (voir bonus image)."""
    sous_cles = AES_GS.sous_cles(cle)
    donnees = ajouter_bourrage(donnees)
    return b"".join([AES_GS.chiffrer_bloc(sous_cles, donnees[i:i + 16])
                     for i in range(0, len(donnees), 16)])


def aes_cbc_chiffrer(cle, iv, donnees):
    """Mode CBC (bonus) : chaque bloc clair est mélangé au bloc chiffré précédent."""
    if len(iv) != 16:
        raise ErreurGS("CBC : l'IV doit faire 16 octets")
    sous_cles = AES_GS.sous_cles(cle)
    donnees = ajouter_bourrage(donnees)
    precedent, sortie = iv, []
    for i in range(0, len(donnees), 16):
        precedent = AES_GS.chiffrer_bloc(sous_cles, xor_octets(donnees[i:i + 16], precedent))
        sortie.append(precedent)
    return b"".join(sortie)


def aes_cbc_dechiffrer(cle, iv, chiffre):
    if len(iv) != 16 or len(chiffre) == 0 or len(chiffre) % 16 != 0:
        raise ErreurGS("CBC : longueur incorrecte")
    sous_cles = AES_GS.sous_cles(cle)
    precedent, sortie = iv, []
    for i in range(0, len(chiffre), 16):
        bloc = chiffre[i:i + 16]
        sortie.append(xor_octets(AES_GS.dechiffrer_bloc(sous_cles, bloc), precedent))
        precedent = bloc
    return retirer_bourrage(b"".join(sortie))
