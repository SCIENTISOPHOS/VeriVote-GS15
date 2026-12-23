"""
BLOC 3 - HASH-GS-128 : fonction de hachage construite à partir d'AES-GS-128.

Une fonction de hachage résume un message de taille quelconque en 16 octets.
Changer un seul bit du message change complètement l'empreinte.
"""

from blocs.bloc1_arithmetique import entier_vers_octets
from blocs.bloc2_aes import AES_GS, xor_octets

IV_HASH = b"GS15-Hash-128-v1"       # valeur de départ imposée (16 octets)


def bourrage_md(longueur):
    """Bourrage pour un message de `longueur` octets : 0x80, des zéros, longueur en bits."""
    nb_zeros = (-(longueur + 1 + 8)) % 16           # pour tomber sur un multiple de 16
    return b"\x80" + bytes(nb_zeros) + entier_vers_octets(8 * longueur, 8)


def hash_gs(message):
    """Empreinte de 16 octets (construction Matyas-Meyer-Oseas)."""
    donnees = message + bourrage_md(len(message))
    h = IV_HASH
    for i in range(0, len(donnees), 16):
        bloc = donnees[i:i + 16]
        chiffre = AES_GS.chiffrer_bloc(AES_GS.sous_cles(h), bloc)   # E_h(bloc)
        h = xor_octets(chiffre, bloc)                               # ... XOR bloc
    return h


def hmac_gs(cle, message):
    """Bonus : empreinte avec clé. Seul celui qui a la clé peut la calculer."""
    if len(cle) > 16:
        cle = hash_gs(cle)
    cle = cle + bytes(16 - len(cle))
    cle_interne = bytes([octet ^ 0x36 for octet in cle])
    cle_externe = bytes([octet ^ 0x5C for octet in cle])
    return hash_gs(cle_externe + hash_gs(cle_interne + message))


def egalite_sure(x, y):
    """Compare deux chaînes d'octets en un temps qui ne dépend pas de leur contenu."""
    if len(x) != len(y):
        return False
    difference = 0
    for a, b in zip(x, y):
        difference = difference | (a ^ b)
    return difference == 0
