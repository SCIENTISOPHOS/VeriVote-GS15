"""
BLOC 6 - Rabin-GS : transporter une clé AES vers le détenteur de la clé d'archive.

Chiffrer, c'est élever au carré modulo n (facile pour tous).
Déchiffrer, c'est extraire une racine carrée modulo n (facile seulement si l'on
connaît les facteurs p et q de n).
"""

from blocs.bloc1_arithmetique import (
    ErreurGS, bezout, entier_vers_octets, octets_vers_entier, puissance,
)

REDONDANCE = b"\xB7" * 8            # marque placée devant la clé pour la reconnaître


def rabin_envelopper(cle, n):
    """M = 0xB7...B7 || cle, puis c = M^2 mod n."""
    if len(cle) != 16:
        raise ErreurGS("Rabin : la clé à envelopper doit faire 16 octets")
    M = octets_vers_entier(REDONDANCE + cle)
    if M >= n:
        raise ErreurGS("Rabin : le module n est trop petit")
    return M * M % n


def rabin_racines(c, p, q):
    """Les quatre racines carrées de c modulo n = p*q (p et q égaux à 3 modulo 4)."""
    n = p * q
    mp = puissance(c, (p + 1) // 4, p)            # une racine modulo p
    mq = puissance(c, (q + 1) // 4, q)            # une racine modulo q
    _, u, v = bezout(p, q)                        # u*p + v*q = 1
    racines = []
    for rp in (mp, -mp):
        for rq in (mq, -mq):
            # restes chinois : ce nombre vaut rp modulo p et rq modulo q
            racines.append((rp * v * q + rq * u * p) % n)
    return racines


def rabin_ouvrir(c, p, q):
    """Retrouve la clé : c'est la racine qui commence par les 8 octets 0xB7."""
    n = p * q
    if not 0 <= c < n:
        raise ErreurGS("Rabin : enveloppe hors bornes")
    for racine in rabin_racines(c, p, q):
        if racine * racine % n == c and racine < 256 ** 24:
            M = entier_vers_octets(racine, 24)
            if M[:8] == REDONDANCE:
                return M[8:]
    raise ErreurGS("Rabin : enveloppe invalide (redondance 0xB7 introuvable)")
