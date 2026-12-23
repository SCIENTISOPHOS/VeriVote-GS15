"""
ATTAQUE 3 - Graine trop petite.

L'appareil de la victime choisit sa graine parmi 2^20 valeurs seulement. Il produit,
dans cet ordre : un nonce de 8 octets rendu public, la clé de signature, puis les
aléas du bulletin. L'attaquant essaie toutes les graines jusqu'à retrouver le nonce
public ; il peut alors rejouer TOUTE la suite.
"""

import argparse
import os
import tempfile
import time

from libgs15 import DRBG, entier_vers_octets, generer_blum, inverse_mod, octets_vers_entier, puissance
from verivote.formats import Chemins, ecrire_json, lire_json
from verivote.phase1_creation import certifier, creer_cles_electeur, creer_election
from verivote.phase2_vote import creer_bulletin, voter
from verivote.phase3_bordereau import Bordereau
from verivote.phase4_depouillement import depouiller
from verivote.phase5_archivage import archiver
from verivote.phase6_audit import auditer


def muet(*_):
    """Remplace print quand on ne veut pas d'affichage."""


def drbg_faible(n, valeur):
    """Le générateur de l'appareil défectueux : une graine de 3 octets seulement."""
    return DRBG(n, nonce=entier_vers_octets(valeur, 3))


def retrouver_graine(n, nonce_public, bits):
    """Essaie toutes les graines. Renvoie (graine, nombre d'essais)."""
    for valeur in range(2 ** bits):
        if drbg_faible(n, valeur).octets(8) == nonce_public:
            return valeur, valeur + 1
    raise ValueError("graine introuvable")


def dechiffrer_avec_r(bulletin, election, dom, drbg):
    """Rejoue les aléas r du bulletin et retrouve le choix de l'électeur."""
    choix = None
    for j, nom in enumerate(election["choix"]):
        r = drbg.entier(1, dom.q - 1)                       # même tirage que creer_bulletin
        masque = puissance(election["h"], r, dom.p)
        if bulletin["b"][j] * inverse_mod(masque, dom.p) % dom.p == dom.g:       # g^1
            choix = nom
    return choix


def main(arguments=None):
    parseur = argparse.ArgumentParser(description="Attaque 3 : graine faible du DRBG")
    parseur.add_argument("--bits", type=int, default=14,
                         help="taille de l'espace des graines (20 dans le sujet : quelques minutes)")
    options = parseur.parse_args(arguments)

    with tempfile.TemporaryDirectory() as dossier:
        chemins = Chemins(dossier)
        election, dom, _ = creer_election(chemins, "Pour ou contre ?", ["NON", "OUI"],
                                          ["E1", "E2"], afficher=muet)
        n, _, _ = generer_blum(256)                         # module public des appareils

        # La victime
        secret = octets_vers_entier(os.urandom(3)) % 2 ** options.bits
        appareil = drbg_faible(n, secret)
        nonce_public = appareil.octets(8)
        cles = creer_cles_electeur(election, dom, "VICTIME", appareil)
        registre = lire_json(chemins.registre)
        x_autorite = lire_json(chemins.autorite)["x"]
        registre["electeurs"].append(certifier(election, dom, x_autorite, "VICTIME", cles["y"]))
        ecrire_json(chemins.registre, registre)
        bulletin = creer_bulletin(election, dom, cles, 1, 0, appareil)
        Bordereau(chemins.board, election["id"]).ajouter(bulletin)
        voter(chemins, chemins.electeur("E1"), "NON", muet)
        voter(chemins, chemins.electeur("E2"), "OUI", muet)
        print("La victime a voté OUI. Vrai résultat : NON = 1, OUI = 2")

        # L'attaquant : il ne connaît que n, nonce_public et les fichiers publics
        debut = time.perf_counter()
        graine, essais = retrouver_graine(n, nonce_public, options.bits)
        duree = time.perf_counter() - debut
        print("1. Graine retrouvée après %d essais en %.1f s : %s" % (essais, duree, graine == secret))
        print("   Coût : %.0f microsecondes par essai ; 2^20 = %.0f s au pire ; 2^128 = %.0e années"
              % (1e6 * duree / essais, 2 ** 20 * duree / essais,
                 2 ** 128 * duree / essais / 31557600))
        rejeu = drbg_faible(n, graine)
        rejeu.octets(8)
        cles_volees = creer_cles_electeur(election, dom, "VICTIME", rejeu)
        print("2. Clé de signature prédite : %s" % (cles_volees["y"] == cles["y"]))
        print("3. Vote secret lu : %s" % dechiffrer_avec_r(bulletin, election, dom, rejeu))
        bordereau = Bordereau(chemins.board, election["id"])
        bordereau.ajouter(creer_bulletin(election, dom, cles_volees, 0, bordereau.nb_lignes, rejeu))
        resultat, _ = depouiller(chemins, muet)
        archiver(chemins, muet)
        print("4. Bulletin NON forgé et déposé. Résultat publié : NON = %d, OUI = %d"
              % tuple(resultat["T"]))
        print("   Audit : %s <- la fausse signature est parfaite, rien ne la distingue"
              % ("RÉUSSI" if auditer(chemins).succes else "EN ÉCHEC"))
        print("Parade : une graine de 32 octets fournie par le système (os.urandom).")
        return resultat["T"] == [2, 1]


if __name__ == "__main__":
    main()
