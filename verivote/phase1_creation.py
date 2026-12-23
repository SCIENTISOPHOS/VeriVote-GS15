"""
PHASE 1 - Mise en place de l'élection (commandes setup et keygen).

L'autorité fabrique les paramètres publics et les publie dans election.json (signé).
Chaque électeur fabrique son couple de clés ; l'autorité certifie sa clé publique
dans registre.json.
"""

import os
import re

from libgs15 import (
    DRBG, Domaine, defaut_domaine, dsa_signer, dsa_verifier, est_dans_groupe, generer_blum,
    generer_cles, generer_domaine,
)
from verivote.formats import (
    Chrono, ErreurVeriVote, canon, ecrire_json, ecrire_octets, est_entier, est_liste_entiers,
    exiger, exiger_champs, lire_json, signature_valide, signer_json,
)

# Taille des nombres, en bits, selon le mode
MODES = {
    "demo":       {"p": 128,  "rabin": 256,  "drbg": 256},
    "production": {"p": 1024, "rabin": 1024, "drbg": 1024},
}

ECHAUFFEMENT = 16                   # sorties du DRBG jetées au démarrage (voir bloc 4)


def nouveau_drbg(mode):
    """Un générateur d'aléa neuf, ensemencé par le système."""
    n, _, _ = generer_blum(MODES[mode]["drbg"])
    return DRBG(n, echauffement=ECHAUFFEMENT)


# ---------------------------------------------------------------------------
# Lire election.json
# ---------------------------------------------------------------------------

def lire_election(chemin):
    """Lit election.json et vérifie sa FORME. Renvoie (election, domaine)."""
    election = lire_json(chemin)
    exiger_champs(election, {
        "id": str, "question": str, "choix": list, "mode": str, "p": int, "q": int, "g": int,
        "h": int, "h_scrutateurs": list, "y_autorite": int, "n_archive": int, "sig_autorite": list,
    }, "election.json")
    choix, parts = election["choix"], election["h_scrutateurs"]
    exiger(election["mode"] in MODES, "election.json : mode inconnu")
    exiger(len(choix) >= 2 and all(isinstance(c, str) and c for c in choix)
           and len(set(choix)) == len(choix), "election.json : il faut au moins 2 choix distincts")
    p, q, g = election["p"], election["q"], election["g"]
    exiger(7 <= p < 2 ** 4096 and 3 <= q < p, "election.json : p ou q hors bornes")
    exiger(len(parts) >= 1 and est_liste_entiers(parts, len(parts)),
           "election.json : h_scrutateurs doit être une liste d'entiers")
    for nombre in [g, election["h"], election["y_autorite"]] + parts:
        exiger(1 < nombre < p, "election.json : g ou clé publique hors bornes")
    exiger(election["n_archive"] > 2 ** 192, "election.json : n_archive trop petit")
    return election, Domaine(p, q, g)


def charger_election(chemin):
    """Lit election.json et vérifie AUSSI la signature de l'autorité avant de s'en servir."""
    election, dom = lire_election(chemin)
    exiger(signature_valide(dom, election["y_autorite"], election, "sig_autorite"),
           "election.json : la signature de l'autorité est invalide (fichier modifié ?)")
    return election, dom


def charger_secret(chemin, election, champs):
    """Lit un fichier de clé secrète et vérifie qu'il appartient à cette élection."""
    secret = lire_json(chemin)
    exiger_champs(secret, dict(champs, election=str), chemin)
    exiger(secret["election"] == election["id"], "%s : cette clé vient d'une autre élection" % chemin)
    return secret


# ---------------------------------------------------------------------------
# Le registre des électeurs
# ---------------------------------------------------------------------------

def message_certificat(election, electeur, y):
    """Ce que l'autorité signe : « dans cette élection, la clé de cet électeur est y »."""
    return canon({"election": election["id"], "electeur": electeur, "y": y})


def certifier(election, dom, x_autorite, electeur, y):
    """Fabrique l'entrée du registre pour un électeur."""
    signature = dsa_signer(dom, x_autorite, message_certificat(election, electeur, y))
    return {"electeur": electeur, "y": y, "cert": list(signature)}


def defaut_certificat(entree, election, dom, deja_inscrits):
    """Renvoie None si l'entrée du registre est valable, sinon la raison du refus."""
    if (not isinstance(entree, dict) or not isinstance(entree.get("electeur"), str)
            or not est_entier(entree.get("y")) or not est_liste_entiers(entree.get("cert"), 2)):
        return "entrée mal formée"
    electeur, y = entree["electeur"], entree["y"]
    if electeur in deja_inscrits:
        return "%s est inscrit deux fois" % electeur
    if not est_dans_groupe(y, dom):
        return "la clé de %s est hors du groupe" % electeur
    if not dsa_verifier(dom, election["y_autorite"],
                        message_certificat(election, electeur, y), *entree["cert"]):
        return "le certificat de %s est invalide" % electeur
    return None


def charger_registre(chemin, election, dom):
    """Renvoie ({electeur: clé publique} pour les entrées valables, [défauts trouvés])."""
    registre = lire_json(chemin)
    exiger_champs(registre, {"election": str, "electeurs": list}, "registre.json")
    exiger(registre["election"] == election["id"], "registre.json : autre élection")
    cles, defauts = {}, []
    for entree in registre["electeurs"]:
        defaut = defaut_certificat(entree, election, dom, cles)
        if defaut is None:
            cles[entree["electeur"]] = entree["y"]
        else:
            defauts.append(defaut)
    return cles, defauts


def exiger_nom_valide(nom):
    """Le nom sert de nom de fichier : on interdit '/', '\\', '.', etc."""
    exiger(isinstance(nom, str) and re.fullmatch(r"[\w-]{1,50}", nom),
           "identifiant d'électeur incorrect : %r (lettres, chiffres, - et _ seulement)" % (nom,))


def creer_cles_electeur(election, dom, electeur, drbg):
    """Ce que chaque électeur fait chez lui."""
    x, y = generer_cles(dom, drbg)
    return {"election": election["id"], "electeur": electeur, "x": x, "y": y}


# ---------------------------------------------------------------------------
# Commandes setup et keygen
# ---------------------------------------------------------------------------

def creer_election(chemins, question, choix, electeurs, mode="demo", nb_scrutateurs=3,
                   ecraser=False, afficher=print):
    """Commande setup : crée tous les fichiers d'une nouvelle élection."""
    exiger(ecraser or not os.path.exists(chemins.election),
           "une élection existe déjà dans %s (ajoutez --ecraser pour la remplacer)" % chemins.dossier)
    exiger(mode in MODES, "mode inconnu : %s" % mode)
    exiger(len(choix) >= 2 and all(choix) and len(set(choix)) == len(choix),
           "il faut au moins 2 choix distincts")
    exiger(nb_scrutateurs >= 1, "il faut au moins un scrutateur")
    for nom in electeurs:
        exiger_nom_valide(nom)
    exiger(len({nom.lower() for nom in electeurs}) == len(electeurs), "un électeur est en double")
    chrono = Chrono()

    # 1. Les paramètres publics et les clés
    with chrono.etape("générateur d'aléa (module de Blum)"):
        drbg = nouveau_drbg(mode)
    with chrono.etape("premier sûr p et générateur g"):
        dom = generer_domaine(MODES[mode]["p"], drbg)
    with chrono.etape("clé de signature de l'autorité"):
        x_autorite, y_autorite = generer_cles(dom, drbg)
    with chrono.etape("clés des scrutateurs"):
        parts = [generer_cles(dom, drbg) for _ in range(nb_scrutateurs)]
    with chrono.etape("clé d'archive Rabin"):
        n, p_archive, q_archive = generer_blum(MODES[mode]["rabin"])

    # 2. La clé publique de l'élection : le produit des clés publiques des scrutateurs
    h = 1
    for _, h_i in parts:
        h = h * h_i % dom.p

    # 3. election.json, signé par l'autorité
    election = {
        "id": drbg.octets(8).hex(), "question": question, "choix": list(choix), "mode": mode,
        "p": dom.p, "q": dom.q, "g": dom.g,
        "h": h, "h_scrutateurs": [h_i for _, h_i in parts],
        "y_autorite": y_autorite, "n_archive": n,
    }
    signer_json(dom, x_autorite, election, "sig_autorite")
    ecrire_json(chemins.election, election)

    # 4. Les clés secrètes, chacune dans son fichier
    ecrire_json(chemins.autorite, {"election": election["id"], "x": x_autorite, "y": y_autorite})
    ecrire_json(chemins.cle_archive, {"election": election["id"], "n": n, "p": p_archive, "q": q_archive})
    for i, (x_i, h_i) in enumerate(parts, start=1):
        ecrire_json(chemins.scrutateur(i), {"election": election["id"], "indice": i, "x": x_i, "h": h_i})

    # 5. Les électeurs et le registre certifié
    entrees = []
    for nom in electeurs:
        with chrono.etape("clés des électeurs"):
            cles = creer_cles_electeur(election, dom, nom, drbg)
        ecrire_json(chemins.electeur(nom), cles)
        with chrono.etape("certificats des électeurs"):
            entrees.append(certifier(election, dom, x_autorite, nom, cles["y"]))
    ecrire_json(chemins.registre, {"election": election["id"], "electeurs": entrees})

    # 6. Un bordereau vide
    ecrire_octets(chemins.board, b"")
    afficher("Élection %s créée en mode %s : p de %d bits, %d scrutateurs, %d électeurs"
             % (election["id"], mode, dom.p.bit_length(), nb_scrutateurs, len(electeurs)))
    return election, dom, chrono


def inscrire_electeur(chemins, nom, afficher=print):
    """Commande keygen : crée les clés d'un nouvel électeur et le certifie."""
    exiger_nom_valide(nom)
    election, dom = charger_election(chemins.election)
    autorite = charger_secret(chemins.autorite, election, {"x": int})
    registre = lire_json(chemins.registre)
    inscrits, _ = charger_registre(chemins.registre, election, dom)
    exiger(nom.lower() not in {inscrit.lower() for inscrit in inscrits}, "%s est déjà inscrit" % nom)
    chrono = Chrono()
    with chrono.etape("générateur d'aléa (module de Blum)"):
        drbg = nouveau_drbg(election["mode"])
    with chrono.etape("clé DSA de l'électeur"):
        cles = creer_cles_electeur(election, dom, nom, drbg)
    ecrire_json(chemins.electeur(nom), cles)
    registre["electeurs"].append(certifier(election, dom, autorite["x"], nom, cles["y"]))
    ecrire_json(chemins.registre, registre)
    afficher("%s est inscrit ; ses clés sont dans %s" % (nom, chemins.electeur(nom)))
    return chrono
