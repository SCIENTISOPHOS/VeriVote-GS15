"""
ATTAQUE 4 - Altérations du bordereau après le dépouillement.

Trois altérations (modifier, supprimer, réordonner), chacune jouée deux fois :
  - attaquant naïf   : il change le fichier, sans plus ;
  - attaquant habile : il recalcule ensuite toutes les empreintes de la chaîne.
Dans tous les cas l'audit doit échouer et dire pourquoi.
"""

import json
import shutil
import tempfile

from verivote.formats import Chemins, canon, ecrire_octets
from verivote.phase1_creation import creer_election
from verivote.phase2_vote import voter
from verivote.phase3_bordereau import empreinte_initiale, empreinte_suivante, lire_lignes
from verivote.phase4_depouillement import depouiller
from verivote.phase5_archivage import archiver
from verivote.phase6_audit import auditer


def muet(*_):
    """Remplace print quand on ne veut pas d'affichage."""


def modifier(lignes, election):
    """Ajoute une voix au choix 0 dans le bulletin de la ligne 2 : b <- b * g."""
    lignes[2]["b"][0] = lignes[2]["b"][0] * election["g"] % election["p"]


def supprimer(lignes, election):
    del lignes[3]


def reordonner(lignes, election):
    lignes[1], lignes[4] = lignes[4], lignes[1]


ALTERATIONS = [("Modifier le bulletin de la ligne 2", modifier),
               ("Supprimer la ligne 3", supprimer),
               ("Échanger les lignes 1 et 4", reordonner)]


def recalculer_chaine(lignes, id_election):
    """Ce que fait l'attaquant habile : il refait tous les champs "h"."""
    h = empreinte_initiale(id_election)
    for ligne in lignes:
        ligne["h"] = h.hex()
        h = empreinte_suivante(h, ligne)


def jouer(dossier_reference, election, alterer, habile):
    """Applique une altération sur une copie de l'élection et renvoie le rapport d'audit."""
    with tempfile.TemporaryDirectory() as copie:
        shutil.copytree(dossier_reference, copie, dirs_exist_ok=True)
        chemins = Chemins(copie)
        lignes = [json.loads(texte) for texte in lire_lignes(chemins.board)]
        alterer(lignes, election)
        if habile:
            recalculer_chaine(lignes, election["id"])
        ecrire_octets(chemins.board, b"".join([canon(ligne) + b"\n" for ligne in lignes]))
        return auditer(chemins)


def main(arguments=None):
    with tempfile.TemporaryDirectory() as dossier:
        chemins = Chemins(dossier)
        noms = ["E%d" % i for i in range(1, 7)]
        election, _, _ = creer_election(chemins, "Pour ou contre ?", ["NON", "OUI"], noms, afficher=muet)
        for nom, choix in zip(noms, ["OUI", "NON", "OUI", "OUI", "NON", "OUI"]):
            voter(chemins, chemins.electeur(nom), choix, muet)
        depouiller(chemins, muet)
        archiver(chemins, muet)
        print("Élection d'origine, 6 bulletins : audit %s"
              % ("RÉUSSI" if auditer(chemins).succes else "EN ÉCHEC"))

        tous_detectes = True
        for titre, alterer in ALTERATIONS:
            for habile in (False, True):
                rapport = jouer(dossier, election, alterer, habile)
                print("\n%s - attaquant %s" % (titre, "habile" if habile else "naïf"))
                for statut, nom, detail in rapport.controles:
                    if statut == "ÉCHEC":
                        print("   ÉCHEC %s : %s" % (nom, detail))
                tous_detectes = tous_detectes and not rapport.succes
        print("\nToutes les altérations sont détectées : %s" % tous_detectes)
        return tous_detectes


if __name__ == "__main__":
    main()
