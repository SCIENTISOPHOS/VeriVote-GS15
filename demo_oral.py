"""
DÉMONSTRATION POUR LA SOUTENANCE :  python demo_oral.py

Joue une petite élection dans data/demo, montre les fichiers, puis modifie un bulletin
pour montrer que la signature devient fausse et que l'audit échoue.
Entrée fait passer à l'étape suivante. Option --sans-pause : tout s'enchaîne.
"""

import json
import os
import subprocess
import sys

from attaques.attaque4_bordereau import recalculer_chaine
from verivote.formats import Chemins, canon, ecrire_octets, lire_octets
from verivote.phase1_creation import charger_election, charger_registre
from verivote.phase3_bordereau import lire_lignes
from verivote.phase4_depouillement import motif_rejet

DOSSIER = "data/demo"
CHEMINS = Chemins(DOSSIER)
VOTES = [("E1", "OUI"), ("E2", "NON"), ("E3", "OUI")]
LIGNE = 1                                         # le bulletin de E2, qui a voté NON


def etape(titre):
    if "--sans-pause" not in sys.argv:
        input("\n[Entrée pour continuer]")
    print("\n" + "=" * 78 + "\n" + titre + "\n" + "=" * 78, flush=True)


def lancer(*arguments, attendu=0):
    """Affiche puis exécute une vraie commande du projet."""
    print("\n> python -m verivote " + " ".join('"%s"' % a if " " in a else a for a in arguments),
          flush=True)
    code = subprocess.run([sys.executable, "-m", "verivote", *arguments]).returncode
    if code != attendu:
        sys.exit("Arrêt de la démo : code de retour %d au lieu de %d" % (code, attendu))


def montrer(chemin):
    """Affiche un fichier JSON, en coupant les lignes trop longues."""
    print("\n--- " + chemin.replace("\\", "/"))
    for ligne in json.dumps(json.loads(lire_octets(chemin)), indent=2, ensure_ascii=False).split("\n"):
        print(ligne if len(ligne) <= 100 else ligne[:97] + "...")


def lire_bulletins():
    return [json.loads(texte) for texte in lire_lignes(CHEMINS.board)]


def ecrire_bulletins(bulletins):
    ecrire_octets(CHEMINS.board, b"".join([canon(bulletin) + b"\n" for bulletin in bulletins]))


def etat_signature(bulletin):
    """Contrôle un seul bulletin, avec la même fonction que le dépouillement et l'audit."""
    election, dom = charger_election(CHEMINS.election)
    cles_publiques, _ = charger_registre(CHEMINS.registre, election, dom)
    motif = motif_rejet(bulletin, LIGNE, election, dom, cles_publiques)
    print("Bulletin de %s : %s" % (bulletin["electeur"], motif or "signature valide"))


def main():
    os.chdir(os.path.dirname(os.path.abspath(__file__)))

    etape("1. Créer l'élection : 3 électeurs, 3 scrutateurs")
    lancer("setup", "--question", "Approuvez-vous le projet ?", "--nb-electeurs", "3",
           "--dossier", DOSSIER, "--ecraser")
    montrer(CHEMINS.election)

    etape("2. Voter")
    for nom, choix in VOTES:
        lancer("vote", "--dossier", DOSSIER, "--cles", "%s/cles/%s.json" % (DOSSIER, nom),
               "--choix", choix)

    etape("3. Regarder un bulletin dans l'urne : le vote n'est pas lisible")
    print(json.dumps(lire_bulletins()[LIGNE], indent=2))
    etat_signature(lire_bulletins()[LIGNE])

    etape("4. Dépouiller et archiver : seul le total est déchiffré")
    lancer("tally", "--dossier", DOSSIER)
    lancer("archive", "--dossier", DOSSIER)
    montrer(CHEMINS.resultat)

    etape("5. Auditer l'élection : tout doit être OK")
    lancer("audit", "--dossier", DOSSIER, "--cle-archive", CHEMINS.cle_archive.replace("\\", "/"))

    original = lire_octets(CHEMINS.board)
    try:
        etape("6. Tricher : ajouter une voix OUI dans le bulletin de E2 (b devient b * g)")
        election = json.loads(lire_octets(CHEMINS.election))
        oui = election["choix"].index("OUI")
        bulletins = lire_bulletins()
        print("b avant :", bulletins[LIGNE]["b"][oui])
        bulletins[LIGNE]["b"][oui] = bulletins[LIGNE]["b"][oui] * election["g"] % election["p"]
        print("b après :", bulletins[LIGNE]["b"][oui])
        ecrire_bulletins(bulletins)
        etat_signature(bulletins[LIGNE])
        lancer("audit", "--dossier", DOSSIER, attendu=1)

        etape("7. Tricher mieux : recalculer en plus toutes les empreintes de la chaîne")
        recalculer_chaine(bulletins, election["id"])
        ecrire_bulletins(bulletins)
        lancer("audit", "--dossier", DOSSIER, attendu=1)
    finally:
        ecrire_octets(CHEMINS.board, original)    # l'urne d'origine est toujours remise

    etape("8. Remettre l'urne d'origine : l'audit réussit de nouveau")
    lancer("audit", "--dossier", DOSSIER)


if __name__ == "__main__":
    main()
