"""
L'interface en ligne de commande :  python -m verivote <commande> [options]

Code de retour : 0 = succès ; 1 = audit ou simulation en échec ; 2 = erreur.
"""

import argparse
import sys

from libgs15 import ErreurGS
from verivote.formats import Chemins, ErreurVeriVote, exiger, lire_json
from verivote.phase1_creation import creer_election, inscrire_electeur
from verivote.phase2_vote import voter
from verivote.phase4_depouillement import depouiller
from verivote.phase5_archivage import archiver, extraire_archive
from verivote.phase6_audit import auditer
from verivote.simulation import simuler

FICHIERS_PUBLICS = ["election", "registre", "board", "resultat", "archive", "archivage"]


def lire_chemins(options):
    """Construit l'objet Chemins à partir des options --dossier, --election, --board..."""
    return Chemins(options.dossier, **{nom: getattr(options, nom, None) for nom in FICHIERS_PUBLICS})


def afficher_durees(chrono):
    print("Durées :")
    for ligne in chrono.lignes():
        print(ligne)


# ---------------------------------------------------------------------------
# Une fonction par commande
# ---------------------------------------------------------------------------

def commande_setup(options):
    noms = ["E%d" % i for i in range(1, options.nb_electeurs + 1)]
    if options.electeurs:
        noms = lire_json(options.electeurs)
        exiger(isinstance(noms, list), "%s : une liste de noms est attendue" % options.electeurs)
    _, _, chrono = creer_election(lire_chemins(options), options.question, options.choix, noms,
                                  options.mode, options.scrutateurs, options.ecraser)
    afficher_durees(chrono)
    return 0


def commande_keygen(options):
    afficher_durees(inscrire_electeur(lire_chemins(options), options.nom))
    return 0


def commande_vote(options):
    _, _, chrono = voter(lire_chemins(options), options.cles, options.choix)
    afficher_durees(chrono)
    return 0


def commande_tally(options):
    _, chrono = depouiller(lire_chemins(options))
    afficher_durees(chrono)
    return 0


def commande_archive(options):
    _, chrono = archiver(lire_chemins(options))
    afficher_durees(chrono)
    return 0


def commande_audit(options):
    rapport = auditer(lire_chemins(options), options.cle_archive)
    print(rapport.texte())
    return 0 if rapport.succes else 1


def commande_ouvrir_archive(options):
    extraire_archive(lire_chemins(options), options.cle_archive, options.sortie)
    return 0


def commande_simulate(options):
    succes, _, _ = simuler(lire_chemins(options), options.electeurs, options.erreur, options.mode,
                           options.scrutateurs, options.graine)
    return 0 if succes else 1


# ---------------------------------------------------------------------------
# Description des options
# ---------------------------------------------------------------------------

def construire_parseur():
    parseur = argparse.ArgumentParser(prog="python -m verivote",
                                      description="VeriVote-GS : vote électronique vérifiable")
    commandes = parseur.add_subparsers(dest="commande", required=True, metavar="commande")

    def ajouter(nom, fonction, aide, fichiers=(), mode=False, dossier=None):
        """Déclare une commande avec les options qu'elle partage avec d'autres."""
        commande = commandes.add_parser(nom, help=aide, description=aide)
        commande.set_defaults(fonction=fonction)
        commande.add_argument("--dossier", default=dossier, help="dossier de l'élection (défaut : %s)"
                              % (dossier or "celui de --election, sinon data"))
        for fichier in fichiers:
            commande.add_argument("--" + fichier, help="chemin du fichier %s" % fichier)
        if mode:
            choix_mode = commande.add_mutually_exclusive_group()
            choix_mode.add_argument("--demo", dest="mode", action="store_const", const="demo",
                                    help="petits nombres (128 bits), rapide : c'est le défaut")
            choix_mode.add_argument("--production", dest="mode", action="store_const",
                                    const="production", help="nombres de 1024 bits")
            commande.set_defaults(mode="demo")
            commande.add_argument("--scrutateurs", type=int, default=3, help="nombre de scrutateurs")
        return commande

    c = ajouter("setup", commande_setup, "Phase 1 : crée une élection", mode=True)
    c.add_argument("--question", required=True)
    c.add_argument("--choix", nargs="+", default=["NON", "OUI"])
    c.add_argument("--electeurs", help='fichier JSON contenant la liste des noms : ["E1", "E2"]')
    c.add_argument("--nb-electeurs", type=int, default=20, help="sans --electeurs : crée E1, E2, ...")
    c.add_argument("--ecraser", action="store_true", help="remplace une élection existante")

    c = ajouter("keygen", commande_keygen, "Phase 1 : inscrit un électeur de plus", ["election", "registre"])
    c.add_argument("--nom", "--id", required=True)

    c = ajouter("vote", commande_vote, "Phases 2 et 3 : vote", ["election", "board"])
    c.add_argument("--cles", required=True, help="fichier de clés de l'électeur (data/cles/E1.json)")
    c.add_argument("--choix", required=True)

    ajouter("tally", commande_tally, "Phase 4 : dépouille", ["election", "registre", "board", "resultat"])
    ajouter("archive", commande_archive, "Phase 5 : archive", FICHIERS_PUBLICS)

    c = ajouter("audit", commande_audit, "Phase 6 : vérifie tout", FICHIERS_PUBLICS)
    c.add_argument("--cle-archive", help="clé secrète d'archive, pour vérifier aussi le déchiffrement")

    c = ajouter("ouvrir-archive", commande_ouvrir_archive, "Déchiffre l'archive",
                ["election", "archive", "archivage"])
    c.add_argument("--cle-archive", required=True)
    c.add_argument("--sortie", required=True, help="dossier où écrire les fichiers restitués")

    c = ajouter("simulate", commande_simulate, "Joue une élection complète avec des incidents",
                mode=True, dossier="data/simulation")
    c.add_argument("--electeurs", type=int, default=25)
    c.add_argument("--erreur", type=float, default=0.1, help="proportion d'incidents (0 à 1)")
    c.add_argument("--graine", help="rend le scénario rejouable à l'identique")
    return parseur


def main(arguments=None):
    if hasattr(sys.stdout, "reconfigure"):        # ne jamais planter sur un accent à l'affichage
        sys.stdout.reconfigure(errors="replace")
        sys.stderr.reconfigure(errors="replace")
    options = construire_parseur().parse_args(arguments)
    try:
        return options.fonction(options)
    except (ErreurVeriVote, ErreurGS) as erreur:
        print("ERREUR : %s" % erreur, file=sys.stderr)
    except KeyboardInterrupt:
        print("Interrompu.", file=sys.stderr)
    except (OSError, ArithmeticError, LookupError, TypeError, ValueError) as erreur:
        # dernier filet : une donnée malveillante que nous n'aurions pas prévue
        print("ERREUR : donnée inattendue (%s : %s)" % (type(erreur).__name__, erreur), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
