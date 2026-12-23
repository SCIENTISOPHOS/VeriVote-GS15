"""
Simulation d'une élection complète (commande simulate) avec des incidents volontaires.

Le simulateur connaît le vrai vote de chacun : il sait donc quel résultat le
dépouillement DOIT trouver, malgré les bulletins faux, recopiés ou illisibles.
"""

import os
import shutil

from libgs15 import DRBG, generer_blum, inverse_mod
from verivote.formats import Chrono, ecrire_octets, exiger, lire_json, signer_json
from verivote.phase1_creation import ECHAUFFEMENT, MODES, creer_cles_electeur, creer_election
from verivote.phase2_vote import creer_bulletin
from verivote.phase3_bordereau import Bordereau
from verivote.phase4_depouillement import depouiller
from verivote.phase5_archivage import archiver
from verivote.phase6_audit import auditer

# Incidents où le bulletin de l'électeur est lui-même incorrect : sa voix est perdue
BULLETIN_ABIME = ["signature_invalide", "contenu_altere", "hors_groupe"]
# Incidents où une ligne parasite s'ajoute : la voix de l'électeur compte quand même
LIGNE_PARASITE = ["inconnu", "rejeu", "malforme", "autre_election"]
# "doublon" : l'électeur vote une deuxième fois, seul son dernier vote compte
INCIDENTS = BULLETIN_ABIME + LIGNE_PARASITE + ["doublon"]
# Module de Blum FIXE, réservé au hasard du scénario : la suite du DRBG dépend de la graine ET du
# module, il faut donc garder le même pour rejouer un scénario. Il ne protège aucun secret.
MODULE_SCENARIO = 0xacfcdf516878692d6480a074dcca1e6993b55fa02638e84f551e3a19e626af19


def abimer(incident, bulletin, dom, cles):
    """Rend incorrect un bulletin qui était valable."""
    if incident == "signature_invalide":
        r, s = bulletin["sig"]
        bulletin["sig"] = [r, s % (dom.q - 1) + 1]                 # un autre s, dans les bornes
    elif incident == "contenu_altere":                             # +1 voix au choix 0, -1 au choix 1
        bulletin["b"][0] = bulletin["b"][0] * dom.g % dom.p
        bulletin["b"][1] = bulletin["b"][1] * inverse_mod(dom.g, dom.p) % dom.p
    elif incident == "hors_groupe":                                # p-1 n'est pas d'ordre q
        bulletin["a"][0] = dom.p - 1
        signer_json(dom, cles["x"], bulletin)                      # et il re-signe : signature valable
    return bulletin


def fabriquer_parasite(incident, election, dom, cles, ancien, num, drbg):
    """Fabrique une ligne qui n'aurait jamais dû être déposée."""
    if incident == "inconnu":                                      # personne non inscrite
        intrus = creer_cles_electeur(election, dom, "INTRUS", drbg)
        return creer_bulletin(election, dom, intrus, 0, num, drbg)
    if incident == "rejeu":                                        # copie d'un ancien bulletin
        return ancien
    if incident == "autre_election":
        autre = dict(election, id="00" * 8)
        return creer_bulletin(autre, dom, cles, 0, num, drbg)
    return {"a": "0xZZ", "b": [-1, 2 ** 5000], "electeur": cles["electeur"],      # malforme
            "election": election["id"], "num": "?", "sig": [0, 0]}


def preparer_dossier(dossier):
    """Vide le dossier, mais SEULEMENT s'il a été créé par une simulation précédente."""
    temoin = os.path.join(dossier, "simulation.txt")
    if os.path.exists(dossier) and os.listdir(dossier):
        exiger(os.path.exists(temoin),
               "%s contient déjà des fichiers qui ne viennent pas d'une simulation" % dossier)
        shutil.rmtree(dossier)
    ecrire_octets(temoin, "Dossier créé par la commande simulate.\n".encode("utf-8"))


def simuler(chemins, nb_electeurs=25, taux_incidents=0.1, mode="demo", nb_scrutateurs=3,
            graine=None, afficher=print):
    """Joue les 6 phases. Renvoie (succès, rapport d'audit, durées)."""
    exiger(nb_electeurs >= 1, "il faut au moins un électeur")
    exiger(0 <= taux_incidents <= 1, "le taux d'incidents doit être entre 0 et 1")
    preparer_dossier(chemins.dossier)
    chrono = Chrono()

    afficher("=== Phase 1 : mise en place ===")
    noms = ["E%d" % i for i in range(1, nb_electeurs + 1)]
    with chrono.etape("1. mise en place"):
        election, dom, details = creer_election(chemins, "Approuvez-vous le projet VeriVote ?",
                                                ["NON", "OUI"], noms, mode, nb_scrutateurs,
                                                afficher=afficher)

    # Le hasard du scénario (qui vote quoi, quels incidents). Avec --graine, il est rejouable.
    hasard = DRBG(MODULE_SCENARIO, nonce=graine.encode("utf-8") if graine else None, echauffement=ECHAUFFEMENT)
    # Chaque électeur a son propre générateur, avec sa propre graine
    n_appareils, _, _ = generer_blum(MODES[mode]["drbg"])

    afficher("=== Phases 2 et 3 : vote et bordereau ===")
    vote_attendu = {}                             # électeur -> son dernier vote valable
    compteur = {incident: 0 for incident in INCIDENTS}
    deja_publies, a_revoter = [], []
    bordereau = Bordereau(chemins.board, election["id"])

    def deposer_vote(cles, incident=None):
        drbg = DRBG(n_appareils, echauffement=ECHAUFFEMENT)
        choix = hasard.entier(0, 1)
        bulletin = creer_bulletin(election, dom, cles, choix, bordereau.nb_lignes, drbg)
        if incident in BULLETIN_ABIME:
            bordereau.ajouter(abimer(incident, bulletin, dom, cles))
        else:
            bordereau.ajouter(bulletin)
            deja_publies.append(bulletin)
            vote_attendu[cles["electeur"]] = choix
        if incident in LIGNE_PARASITE:
            ancien = deja_publies[hasard.entier(0, len(deja_publies) - 1)]
            bordereau.ajouter(fabriquer_parasite(incident, election, dom, cles, ancien,
                                                 bordereau.nb_lignes, drbg))

    with chrono.etape("2-3. vote et bordereau"):
        for nom in noms:
            cles = lire_json(chemins.electeur(nom))
            incident = None
            if hasard.entier(1, 10000) <= taux_incidents * 10000:
                incident = INCIDENTS[hasard.entier(0, len(INCIDENTS) - 1)]
                compteur[incident] += 1
            deposer_vote(cles, incident)
            if incident == "doublon":
                a_revoter.append(cles)
        for cles in a_revoter:
            deposer_vote(cles)
    afficher("%d lignes ; incidents : %s" % (bordereau.nb_lignes, ", ".join(
        "%s x%d" % couple for couple in compteur.items() if couple[1]) or "aucun"))

    afficher("=== Phase 4 : dépouillement ===")
    with chrono.etape("4. dépouillement"):
        resultat, _ = depouiller(chemins, afficher=afficher)
    votes = list(vote_attendu.values())
    attendu = [votes.count(0), votes.count(1)]
    conforme = resultat["T"] == attendu
    afficher("Résultat attendu : NON = %d, OUI = %d -> %s"
             % (attendu[0], attendu[1], "CONFORME" if conforme else "NON CONFORME"))

    afficher("=== Phase 5 : archivage ===")
    with chrono.etape("5. archivage"):
        archiver(chemins, afficher=afficher)

    afficher("=== Phase 6 : audit ===")
    with chrono.etape("6. audit"):
        rapport = auditer(chemins, chemins.cle_archive)
    afficher(rapport.texte())

    afficher("=== Durées ===")
    for ligne in chrono.lignes() + ["  Détail de la mise en place :"] + details.lignes():
        afficher(ligne)
    for etape in ("2-3. vote et bordereau", "4. dépouillement", "6. audit"):
        afficher("  %-42s %9.1f bulletins/s" % (etape, bordereau.nb_lignes / chrono.temps[etape]))
    return conforme and rapport.succes, rapport, chrono
