"""
Interface en ligne de commande de VeriVote-GS.

    python -m verivote setup    --question "..." --electeurs electeurs.json [--demo | --production]
    python -m verivote keygen   --id E21
    python -m verivote vote     --cles data/cles/E1.json --choix OUI
    python -m verivote tally
    python -m verivote archive
    python -m verivote audit    [--cle-archive data/secrets/archive_rabin.json]
    python -m verivote simulate --electeurs 25 --erreur 0.1 [--demo | --production]

Toutes les commandes travaillent dans --dossier (defaut : data). Code de retour :
0 = succes, 1 = audit/simulation en echec, 2 = erreur (diagnostic affiche, jamais de trace brute).
"""

import argparse
import json
import sys

import verivote  # noqa: F401  (ajuste sys.path pour trouver libgs15)
from libgs15 import ErreurGS
from verivote.formats import ErreurVeriVote, lire_json
from verivote import protocole


def lire_liste_electeurs(chemin_fichier):
    """electeurs.json : soit ["E1", "E2", ...], soit {"electeurs": [...]}."""
    donnees = lire_json(chemin_fichier, "liste des electeurs")
    if isinstance(donnees, dict):
        donnees = donnees.get("electeurs")
    if not isinstance(donnees, list) or not all(isinstance(e, str) and e for e in donnees):
        raise ErreurVeriVote("electeurs.json : liste d'identifiants (chaines) attendue")
    return donnees


def cmd_setup(args):
    if args.electeurs:
        electeurs = lire_liste_electeurs(args.electeurs)
    else:
        electeurs = ["E%d" % i for i in range(1, args.nb_electeurs + 1)]
    _, _, mesures = protocole.setup(args.question, args.choix, electeurs, args.dossier,
                                    mode=args.mode, nb_scrutateurs=args.scrutateurs)
    print("Temps de calcul :")
    for nom, t in mesures.items():
        print("  %-34s %8.3f s" % (nom, t))
    return 0


def cmd_keygen(args):
    protocole.keygen(args.dossier, args.id)
    return 0


def cmd_vote(args):
    protocole.vote(args.dossier, args.cles, args.choix)
    return 0


def cmd_tally(args):
    _, mesures = protocole.tally(args.dossier)
    for nom, t in mesures.items():
        print("  %-34s %8.3f s" % (nom, t))
    return 0


def cmd_archive(args):
    protocole.archive(args.dossier)
    return 0


def cmd_audit(args):
    from verivote.audit import auditer
    fichiers = {"election": args.election, "registre": args.registre, "board": args.board,
                "resultat": args.resultat, "archive": args.archive, "archivage": args.archivage}
    rapport = auditer(args.dossier, chemin_cle_archive=args.cle_archive, fichiers=fichiers)
    print(rapport.texte())
    return 0 if rapport.succes else 1


def cmd_ouvrir_archive(args):
    from verivote.formats import lire_octets
    archivage = lire_json(protocole.chemin(args.dossier, "archivage"), "archivage.json")
    cle = lire_json(args.cle_archive, "cle d'archive")
    contenu = protocole.ouvrir_archive(lire_octets(protocole.chemin(args.dossier, "archive"), "archive.bin"),
                                       archivage, cle)
    resultat = json.loads(contenu["resultat.json"])
    print("Archive ouverte : %d lignes de bordereau ; resultat T = %s"
          % (contenu["board.jsonl"].count("\n"), resultat.get("T")))
    return 0


def cmd_simulate(args):
    from verivote.simulation import simuler
    if args.electeurs < 1 or not 0 <= args.erreur <= 1:
        raise ErreurVeriVote("--electeurs >= 1 et 0 <= --erreur <= 1 attendus")
    succes, _, _ = simuler(args.electeurs, args.erreur, args.mode, args.scrutateurs,
                           args.dossier, args.graine)
    return 0 if succes else 1


def construire_parseur():
    parseur = argparse.ArgumentParser(prog="python -m verivote",
                                      description="VeriVote-GS : vote electronique verifiable (GS15)")
    sous = parseur.add_subparsers(dest="commande", required=True)

    def ajouter_mode(p):
        groupe = p.add_mutually_exclusive_group()
        groupe.add_argument("--demo", dest="mode", action="store_const", const="demo",
                            help="parametres courts (p de 128 bits), rapide (defaut)")
        groupe.add_argument("--production", dest="mode", action="store_const", const="production",
                            help="parametres de production (p de 1024 bits)")
        p.set_defaults(mode="demo")

    p = sous.add_parser("setup", help="phase 1 : cree l'election, les cles et le registre certifie")
    p.add_argument("--question", required=True)
    p.add_argument("--choix", nargs="+", default=["NON", "OUI"])
    p.add_argument("--electeurs", help="fichier JSON : liste des identifiants d'electeurs")
    p.add_argument("--nb-electeurs", type=int, default=20, help="si --electeurs absent : E1..En")
    p.add_argument("--scrutateurs", type=int, default=3, help="nombre de scrutateurs (cle repartie)")
    p.add_argument("--dossier", default="data")
    ajouter_mode(p)
    p.set_defaults(fonction=cmd_setup)

    p = sous.add_parser("keygen", help="genere et certifie la cle DSA-GS d'un nouvel electeur")
    p.add_argument("--id", required=True)
    p.add_argument("--dossier", default="data")
    p.set_defaults(fonction=cmd_keygen)

    p = sous.add_parser("vote", help="phase 2 : chiffre, signe et depose un bulletin")
    p.add_argument("--cles", required=True, help="fichier de cles de l'electeur (data/cles/E1.json)")
    p.add_argument("--choix", required=True)
    p.add_argument("--dossier", default="data")
    p.set_defaults(fonction=cmd_vote)

    p = sous.add_parser("tally", help="phase 4 : depouillement homomorphe et PV signe")
    p.add_argument("--dossier", default="data")
    p.set_defaults(fonction=cmd_tally)

    p = sous.add_parser("archive", help="phase 5 : archive chiffree (AES-GS-CTR + Rabin-GS)")
    p.add_argument("--dossier", default="data")
    p.set_defaults(fonction=cmd_archive)

    p = sous.add_parser("audit", help="phase 6 : rejoue et verifie tout (verdict detaille)")
    p.add_argument("--dossier", default="data")
    for nom in ("election", "registre", "board", "resultat", "archive", "archivage"):
        p.add_argument("--" + nom, help="chemin de %s (defaut : dans --dossier)" % nom)
    p.add_argument("--cle-archive", help="cle privee Rabin pour verifier le dechiffrement de l'archive")
    p.set_defaults(fonction=cmd_audit)

    p = sous.add_parser("ouvrir-archive", help="dechiffre l'archive avec la cle d'archive")
    p.add_argument("--dossier", default="data")
    p.add_argument("--cle-archive", required=True)
    p.set_defaults(fonction=cmd_ouvrir_archive)

    p = sous.add_parser("simulate", help="simulation complete avec evenements adverses")
    p.add_argument("--electeurs", type=int, default=25)
    p.add_argument("--erreur", type=float, default=0.1, help="proportion d'evenements adverses")
    p.add_argument("--scrutateurs", type=int, default=3)
    p.add_argument("--graine", help="graine du scenario (reproductible)")
    p.add_argument("--dossier", default="data/simulation")
    ajouter_mode(p)
    p.set_defaults(fonction=cmd_simulate)
    return parseur


def main(argv=None):
    args = construire_parseur().parse_args(argv)
    try:
        return args.fonction(args)
    except (ErreurVeriVote, ErreurGS) as e:
        print("ERREUR : %s" % e, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrompu", file=sys.stderr)
        return 130
    except (KeyError, TypeError, ValueError, IndexError, OSError) as e:
        # Filet de securite : une donnee malformee non anticipee ne doit pas produire de trace brute
        print("ERREUR : donnee invalide ou inattendue (%s: %s)" % (type(e).__name__, e), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
