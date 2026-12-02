"""
Simulation complete d'une election (commande `simulate`) : >= 20 electeurs, avec une proportion
d'evenements errones ou adverses, puis depouillement, archivage, audit et statistiques de temps.

Les choix du scenario (qui vote quoi, quels incidents) sont tires avec un DRBG-GS (et non avec
`random`, reserve par le sujet a la recherche de nombres premiers) ; l'option --graine rend le
scenario reproductible.
"""

import os
import shutil
import time

from libgs15 import DRBGGS, inverse_mod, generer_module_blum
from verivote.audit import auditer
from verivote.formats import lire_json, signer_objet
from verivote.protocole import (
    MODES, Bordereau, archive, chemin, chemin_cle_electeur, creer_bulletin, generer_cle_electeur,
    setup, tally,
)

EVENEMENTS = [
    # evenements portes par l'electeur lui-meme (son bulletin est defectueux)
    "doublon",             # il vote deux fois : seul le dernier bulletin compte
    "signature_invalide",  # signature corrompue
    "contenu_altere",      # bulletin modifie apres signature (tentative de changer le vote)
    "hors_groupe",         # electeur malveillant : composante a = p - 1 (pas un carre)
    # evenements d'un attaquant exterieur (l'electeur vote normalement en plus)
    "inconnu",             # bulletin d'une personne non inscrite
    "rejeu",               # recopie d'un bulletin valide deja publie
    "malforme",            # ligne JSON aux champs invalides (types, bornes)
    "autre_election",      # bulletin signe mais destine a une autre election
]


def simuler(nb_electeurs=25, taux_erreur=0.1, mode="demo", nb_scrutateurs=3,
            dossier=os.path.join("data", "simulation"), graine=None, journal=print):
    if nb_electeurs < 1:
        raise ValueError("au moins un electeur")
    if os.path.isdir(dossier):
        shutil.rmtree(dossier)
    stats = {}
    electeurs = ["E%d" % i for i in range(1, nb_electeurs + 1)]

    # ---------------------------------------------------------------- phase 1
    journal("=== Phase 1 : mise en place (%s) ===" % mode)
    debut = time.perf_counter()
    election, dom, mesures = setup("Approuvez-vous le projet VeriVote ?", ["NON", "OUI"], electeurs,
                                   dossier, mode=mode, nb_scrutateurs=nb_scrutateurs, journal=journal)
    stats["setup (total)"] = time.perf_counter() - debut
    for nom, t in mesures.items():
        stats["  setup / " + nom] = t

    # Alea du scenario et des electeurs : un module de Blum public partage, une graine par appareil
    n_blum, _, _ = generer_module_blum(MODES[mode]["bits_drbg"])
    scenario = DRBGGS(n=n_blum, nonce=graine.encode() if graine else None)
    k = len(election["choix"])

    def tirage(proba):
        return scenario.entier_aleatoire(0, 9999) < int(proba * 10000)

    # ---------------------------------------------------------------- phases 2-3
    journal("=== Phases 2-3 : vote et bordereau ===")
    bordereau = Bordereau(chemin(dossier, "board"), election["id"])
    attendu = {}                 # electeur -> indice du choix de son dernier bulletin valide
    incidents = {e: 0 for e in EVENEMENTS}
    deuxieme_tour = []           # (cle, choix) des electeurs qui revoteront
    publies = []                 # bulletins valides deja publies (pour le rejeu)
    nb_lignes_temps = 0
    debut_vote = time.perf_counter()

    for electeur in electeurs:
        cle = lire_json(chemin_cle_electeur(dossier, electeur), "cle electeur")
        appareil = DRBGGS(n=n_blum)                       # DRBG propre a l'appareil de l'electeur
        choix = scenario.entier_aleatoire(0, k - 1)
        evenement = EVENEMENTS[scenario.entier_aleatoire(0, len(EVENEMENTS) - 1)] if tirage(taux_erreur) else None
        bulletin = creer_bulletin(election, dom, cle, choix, bordereau.nb_lignes, appareil)
        nb_lignes_temps += 1
        if evenement is None or evenement in ("inconnu", "rejeu", "malforme", "autre_election"):
            bordereau.ajouter(bulletin)
            attendu[electeur] = choix
            publies.append(bulletin)
        elif evenement == "doublon":
            bordereau.ajouter(bulletin)
            attendu[electeur] = choix
            deuxieme_tour.append((cle, scenario.entier_aleatoire(0, k - 1)))
        elif evenement == "signature_invalide":
            r, s = bulletin["sig"]
            bulletin["sig"] = [r, s + 1 if s + 1 < dom.q else 1]
            bordereau.ajouter(bulletin)
        elif evenement == "contenu_altere":
            autre = (choix + 1) % k                       # on tente de deplacer la voix
            bulletin["b"][choix] = (bulletin["b"][choix] * inverse_mod(dom.g, dom.p)) % dom.p
            bulletin["b"][autre] = (bulletin["b"][autre] * dom.g) % dom.p
            bordereau.ajouter(bulletin)
        elif evenement == "hors_groupe":
            bulletin["a"][0] = dom.p - 1                  # -1 n'est pas un carre modulo p
            signer_objet(dom, cle["x"], bulletin, "sig", exclus=("h",))
            bordereau.ajouter(bulletin)

        if evenement == "inconnu":
            intrus = generer_cle_electeur(election, dom, "INTRUS-" + electeur, appareil)
            bordereau.ajouter(creer_bulletin(election, dom, intrus, 0, bordereau.nb_lignes, appareil))
        elif evenement == "rejeu":
            copie = dict(publies[scenario.entier_aleatoire(0, len(publies) - 1)])
            copie.pop("h", None)
            bordereau.ajouter(copie)
        elif evenement == "malforme":
            bordereau.ajouter({"a": "0xZZ", "b": [-1, 2 ** 5000], "electeur": electeur,
                               "election": election["id"], "num": "?", "sig": [0, 0]})
        elif evenement == "autre_election":
            faux = dict(election, id="00" * 8)
            bordereau.ajouter(creer_bulletin(faux, dom, dict(cle, election="00" * 8), choix,
                                             bordereau.nb_lignes, appareil))
        if evenement:
            incidents[evenement] += 1

    for cle, choix in deuxieme_tour:                       # les electeurs "doublon" revotent
        appareil = DRBGGS(n=n_blum)
        bordereau.ajouter(creer_bulletin(election, dom, cle, choix, bordereau.nb_lignes, appareil))
        attendu[cle["electeur"]] = choix
        nb_lignes_temps += 1
    duree_vote = time.perf_counter() - debut_vote
    stats["vote (chiffrement + signature + depot)"] = duree_vote
    journal("%d lignes au bordereau ; incidents injectes : %s"
            % (bordereau.nb_lignes, ", ".join("%s=%d" % (e, n) for e, n in incidents.items() if n) or "aucun"))

    # ---------------------------------------------------------------- phase 4
    journal("=== Phase 4 : depouillement ===")
    debut = time.perf_counter()
    resultat, mesures = tally(dossier, journal=journal)
    stats["depouillement (total)"] = time.perf_counter() - debut
    for nom, t in mesures.items():
        stats["  tally / " + nom] = t
    attendu_T = [sum(1 for c in attendu.values() if c == j) for j in range(k)]
    conforme = attendu_T == resultat["T"]
    journal("Resultat attendu par le simulateur : %s -> %s"
            % (attendu_T, "CONFORME" if conforme else "NON CONFORME"))

    # ---------------------------------------------------------------- phase 5
    journal("=== Phase 5 : archivage ===")
    debut = time.perf_counter()
    archive(dossier, journal=journal)
    stats["archivage"] = time.perf_counter() - debut

    # ---------------------------------------------------------------- phase 6
    journal("=== Phase 6 : audit ===")
    debut = time.perf_counter()
    rapport = auditer(dossier, chemin_cle_archive=chemin(dossier, "archive_rabin"))
    stats["audit"] = time.perf_counter() - debut
    journal(rapport.texte())

    journal("=== Statistiques de temps ===")
    for nom, t in stats.items():
        journal("  %-48s %8.3f s" % (nom, t))
    journal("  %-48s %8.1f" % ("debit de vote (bulletins/s)", nb_lignes_temps / duree_vote if duree_vote else 0))
    journal("  %-48s %8.1f" % ("debit de depouillement (lignes/s)",
                               bordereau.nb_lignes / stats["depouillement (total)"]))
    return conforme and rapport.succes, rapport, stats
