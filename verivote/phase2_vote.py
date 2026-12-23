"""
PHASE 2 - Le vote (commande vote).

Un bulletin contient UN chiffré par choix : 1 pour le choix de l'électeur, 0 pour les
autres. Exemple avec les choix [NON, OUI] : voter OUI, c'est chiffrer 0 puis 1.
"""

from libgs15 import elgamal_chiffrer
from verivote.formats import Chrono, exiger, signer_json
from verivote.phase1_creation import charger_election, charger_secret, nouveau_drbg
from verivote.phase3_bordereau import Bordereau


def creer_bulletin(election, dom, cles, indice_choix, num, drbg):
    """Chiffre le vote et signe le bulletin.

    num est le numéro de la ligne où le bulletin sera déposé. Comme il est signé, un
    bulletin recopié à une autre ligne (rejeu) est détecté.
    """
    a, b = [], []
    for j in range(len(election["choix"])):
        vote = 1 if j == indice_choix else 0
        r = drbg.entier(1, dom.q - 1)             # aléa neuf pour chaque chiffré
        a_j, b_j = elgamal_chiffrer(dom, election["h"], vote, r)
        a.append(a_j)
        b.append(b_j)
    bulletin = {"election": election["id"], "electeur": cles["electeur"], "num": num, "a": a, "b": b}
    return signer_json(dom, cles["x"], bulletin)


def voter(chemins, chemin_cles, choix, afficher=print):
    """Commande vote : crée le bulletin, le dépose et affiche le reçu."""
    election, dom = charger_election(chemins.election)
    cles = charger_secret(chemin_cles, election, {"electeur": str, "x": int, "y": int})
    exiger(choix in election["choix"],
           "choix inconnu : %s (possibles : %s)" % (choix, ", ".join(election["choix"])))
    bordereau = Bordereau(chemins.board, election["id"])
    drbg = nouveau_drbg(election["mode"])
    chrono = Chrono()
    with chrono.etape("chiffrement et signature"):
        bulletin = creer_bulletin(election, dom, cles, election["choix"].index(choix),
                                  bordereau.nb_lignes, drbg)
    num, recu = bordereau.ajouter(bulletin)
    afficher("Bulletin de %s déposé à la ligne %d" % (cles["electeur"], num))
    afficher("Reçu à conserver : %s" % recu)
    return num, recu, chrono
