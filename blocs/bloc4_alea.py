"""
BLOC 4 - KDF-GS (dérivation de clé) et DRBG-GS (générateur pseudo-aléatoire).

KDF  : transforme un secret en autant d'octets que l'on veut.
DRBG : produit une longue suite d'octets d'apparence aléatoire à partir d'une graine.
"""

import os

from blocs.bloc1_arithmetique import (
    ErreurGS, entier_vers_octets, generer_premier, octets_vers_entier, pgcd, taille_octets,
)
from blocs.bloc3_hachage import hash_gs


def kdf_gs(graine, longueur):
    """H(graine || 0) || H(graine || 1) || H(graine || 2)... coupé à `longueur` octets."""
    sortie = b""
    i = 0
    while len(sortie) < longueur:
        sortie = sortie + hash_gs(graine + entier_vers_octets(i, 4))
        i = i + 1
    return sortie[:longueur]


def generer_blum(bits):
    """Entier de Blum : n = p*q avec p et q premiers, tous deux égaux à 3 modulo 4."""
    p = generer_premier(bits // 2, congru_3_mod_4=True)
    q = generer_premier(bits // 2, congru_3_mod_4=True)
    while q == p:
        q = generer_premier(bits // 2, congru_3_mod_4=True)
    return p * q, p, q


PERIODE_GRAINE = 2 ** 16            # nouvelle graine toutes les 65536 sorties


class DRBG:
    """DRBG-GS : Blum-Blum-Shub modifié (on sort 8 bits par tour au lieu d'un seul).

    n             module de Blum (public)
    nonce         graine ; si elle est absente, 32 octets du système (os.urandom)
    echauffement  nombre de sorties jetées après chaque graine. 0 = la spécification
                  exacte du sujet. L'application utilise 16 : les premières sorties
                  sont biaisées (voir attaques/analyse6_drbg.py).
    """

    def __init__(self, n, nonce=None, echauffement=0):
        self.n = n
        self.echauffement = echauffement
        self.nb_sorties = 0                       # compteur d'appels demandé par le sujet
        self.nb_graines = 0
        self.changer_graine(nonce)

    def changer_graine(self, nonce=None):
        """s0 = H(nonce) mod n."""
        if nonce is None:
            nonce = os.urandom(32)
        self.etat = octets_vers_entier(hash_gs(nonce)) % self.n
        while self.etat < 2 or pgcd(self.etat, self.n) != 1:      # cas dégénérés
            nonce = nonce + b"\x00"
            self.etat = octets_vers_entier(hash_gs(nonce)) % self.n
        self.nb_graines += 1
        self.depuis_graine = 0
        for _ in range(self.echauffement):
            self.etat = self.etat * self.etat % self.n

    def octet(self):
        """Un octet : s <- s^2 mod n, et on sort les 8 bits de poids faible de s."""
        if self.depuis_graine == PERIODE_GRAINE:
            self.changer_graine()
        self.etat = self.etat * self.etat % self.n
        self.nb_sorties += 1
        self.depuis_graine += 1
        return self.etat % 256

    def octets(self, longueur):
        return bytes([self.octet() for _ in range(longueur)])

    def entier(self, mini, maxi):
        """Entier uniforme entre mini et maxi inclus (tirage avec rejet)."""
        if maxi < mini:
            raise ErreurGS("DRBG.entier : intervalle vide")
        etendue = maxi - mini + 1
        nb_octets = taille_octets(etendue)
        bits_en_trop = 8 * nb_octets - etendue.bit_length()
        while True:
            tirage = octets_vers_entier(self.octets(nb_octets)) >> bits_en_trop
            if tirage < etendue:                  # sinon on rejette et on recommence
                return mini + tirage
