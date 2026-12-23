"""
PHASE 3 - Le bordereau public : board.jsonl, une ligne JSON par bulletin.

Chaque ligne contient dans son champ "h" l'empreinte de tout ce qui précède :
    h_0 = H("DEBUT" || id de l'élection)
    h_i = H(h_(i-1) || bulletin i)
Modifier une ancienne ligne change donc toutes les empreintes suivantes.
"""

import os

from libgs15 import hash_gs
from verivote.formats import (
    ErreurVeriVote, canon, decoder_json, ecrire_octets, exiger, lire_octets, sans,
)


def empreinte_initiale(id_election):
    return hash_gs(b"DEBUT" + id_election.encode("utf-8"))


def empreinte_suivante(h, ligne):
    """h_i = H(h_(i-1) || bulletin). Le champ "h" de la ligne ne fait pas partie du bulletin."""
    return hash_gs(h + canon(sans(ligne, "h")))


def lire_lignes(chemin):
    """Les lignes brutes du bordereau (octets), sans la dernière ligne vide."""
    lignes = lire_octets(chemin).split(b"\n")
    while lignes and lignes[-1].strip() == b"":
        lignes.pop()
    return lignes


def cause_rupture(i):
    """Explique une empreinte incorrecte à la ligne i."""
    if i == 0:
        return "ce n'est pas la première ligne d'origine de cette élection"
    return ("la ligne %d a été modifiée ou supprimée, ou la ligne %d a été déplacée ou insérée"
            % (i - 1, i))


def verifier_chaine(lignes, id_election):
    """Recalcule toute la chaîne. Renvoie (bulletins, dernière empreinte)."""
    h = empreinte_initiale(id_election)
    bulletins = []
    for i, texte in enumerate(lignes):
        ligne = decoder_json(texte, "chaîne rompue : ligne %d" % i)
        exiger(isinstance(ligne, dict) and "h" in ligne,
               "chaîne rompue : ligne %d sans empreinte" % i)
        if ligne["h"] != h.hex():
            raise ErreurVeriVote("chaîne rompue à la ligne %d : %s" % (i, cause_rupture(i)))
        h = empreinte_suivante(h, ligne)
        bulletins.append(ligne)
    return bulletins, h


class Bordereau:
    """Le bordereau ouvert en ajout : on ne modifie jamais les lignes existantes."""

    def __init__(self, chemin, id_election):
        self.chemin = chemin
        if not os.path.exists(chemin):
            ecrire_octets(chemin, b"")
        bulletins, self.h = verifier_chaine(lire_lignes(chemin), id_election)
        self.nb_lignes = len(bulletins)

    def ajouter(self, bulletin):
        """Dépose un bulletin. Renvoie (numéro de ligne, reçu)."""
        ligne = dict(bulletin, h=self.h.hex())
        try:
            with open(self.chemin, "ab") as fichier:          # "ab" = ajout à la fin
                fichier.write(canon(ligne) + b"\n")
        except OSError as erreur:
            raise ErreurVeriVote("écriture impossible dans %s (%s)" % (self.chemin, erreur))
        num = self.nb_lignes
        self.nb_lignes = self.nb_lignes + 1
        self.h = empreinte_suivante(self.h, ligne)
        return num, self.h.hex()
