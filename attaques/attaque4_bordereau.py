"""
Attaque 4 -- Alterations du bordereau : modifier un bulletin, supprimer une ligne, reordonner.

Pour chaque alteration on montre la version NAIVE (sans recalcul des empreintes : la chaine casse)
et la version HABILE (l'attaquant recalcule toute la chaine : elle redevient coherente, mais les
signatures, les numeros signes et l'empreinte h_board signee dans le PV la trahissent).
"""

import json
import shutil
import tempfile

import attaques  # noqa: F401
from verivote import protocole as P
from verivote.audit import auditer
from verivote.formats import canon, lire_json


def lire(dossier):
    with open(P.chemin(dossier, "board"), encoding="utf-8") as f:
        return f.read().splitlines()


def ecrire(dossier, lignes):
    with open(P.chemin(dossier, "board"), "w", encoding="utf-8") as f:
        f.write("\n".join(lignes) + "\n")


def recalculer(id_election, lignes):
    h = P.h0(id_election)
    sortie = []
    for texte in lignes:
        ligne = json.loads(texte)
        ligne["h"] = h.hex()
        h = P.empreinte_ligne(h, ligne)
        sortie.append(canon(ligne).decode())
    return sortie


def modifier_bulletin(lignes, election):
    ligne = json.loads(lignes[2])
    p = election["p"]
    ligne["b"][0] = ligne["b"][0] * election["g"] % p          # +1 voix pour le choix 0
    lignes[2] = canon(ligne).decode()
    return lignes


def supprimer(lignes, _election):
    del lignes[3]
    return lignes


def reordonner(lignes, _election):
    lignes[1], lignes[4] = lignes[4], lignes[1]
    return lignes


SCENARIOS = [
    ("modification du bulletin ligne 2 (b multiplie par g)", modifier_bulletin),
    ("suppression de la ligne 3", supprimer),
    ("echange des lignes 1 et 4", reordonner),
]


def main(argv=None):
    silence = lambda *a: None  # noqa: E731
    reference = tempfile.mkdtemp(prefix="attaque4_")
    try:
        election, _, _ = P.setup("Referendum", ["NON", "OUI"], ["E%d" % i for i in range(1, 7)],
                                 reference, journal=silence)
        for i, c in enumerate(["OUI", "NON", "OUI", "OUI", "NON", "OUI"], start=1):
            P.vote(reference, P.chemin_cle_electeur(reference, "E%d" % i), c, journal=silence)
        P.tally(reference, journal=silence)
        P.archive(reference, journal=silence)
        print("Election de reference : 6 bulletins, PV signe, archive ; audit : %s\n"
              % ("REUSSI" if auditer(reference).succes else "ECHEC"))

        for intitule, alteration in SCENARIOS:
            for habile in (False, True):
                dossier = tempfile.mkdtemp(prefix="attaque4_")
                shutil.rmtree(dossier)
                shutil.copytree(reference, dossier)
                lignes = alteration(lire(dossier), election)
                if habile:
                    lignes = recalculer(election["id"], lignes)
                ecrire(dossier, lignes)
                rapport = auditer(dossier)
                print("=== %s -- %s ===" % (intitule, "chaine RECALCULEE" if habile else "sans recalcul"))
                for statut, controle, detail in rapport.controles:
                    if statut != "OK":
                        print("  [%s] %s : %s" % (statut, controle, detail))
                # re-depouillement pour montrer les exclusions provoquees
                if habile:
                    objets, _ = P.verifier_chaine(lignes, election["id"])
                    dom = P.valider_election(election)
                    registre = lire_json(P.chemin(dossier, "registre"), "registre")
                    valides, _ = P.valider_registre(election, dom, registre)
                    _, exclusions = P.analyser_bordereau(objets, election, dom, valides)
                    for e in exclusions:
                        print("    -> ligne %d (%s) exclue : %s" % (e["num"], e["electeur"], e["motif"]))
                print()
                shutil.rmtree(dossier, ignore_errors=True)
    finally:
        shutil.rmtree(reference, ignore_errors=True)


if __name__ == "__main__":
    main()
