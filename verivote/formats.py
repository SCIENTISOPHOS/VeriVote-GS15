"""
Outils communs à toutes les phases : fichiers, JSON, vérification des entrées,
signature d'objets JSON, mesure du temps.

Règle de robustesse du projet : une entrée incorrecte (fichier absent, JSON tronqué,
entier hors bornes...) provoque une ErreurVeriVote avec une phrase claire, jamais un
plantage de Python.
"""

import json
import os
import time
from contextlib import contextmanager

from libgs15 import dsa_signer, dsa_verifier


class ErreurVeriVote(Exception):
    """Erreur de l'application, avec un message compréhensible par l'utilisateur."""


# ---------------------------------------------------------------------------
# Où sont les fichiers d'une élection ?
# ---------------------------------------------------------------------------

class Chemins:
    """Emplacements des fichiers. Chaque fichier public peut être choisi séparément."""

    def __init__(self, dossier=None, election=None, registre=None, board=None,
                 resultat=None, archive=None, archivage=None):
        if dossier is None:         # par défaut : le dossier d'election.json, sinon data/
            dossier = os.path.dirname(election) if election else "data"
        self.dossier = dossier
        # fichiers publics
        self.election = election or os.path.join(dossier, "election.json")
        self.registre = registre or os.path.join(dossier, "registre.json")
        self.board = board or os.path.join(dossier, "board.jsonl")
        self.resultat = resultat or os.path.join(dossier, "resultat.json")
        self.archive = archive or os.path.join(dossier, "archive.bin")
        self.archivage = archivage or os.path.join(dossier, "archivage.json")
        # fichiers secrets (dans la réalité, chacun serait chez son propriétaire)
        self.autorite = os.path.join(dossier, "secrets", "autorite.json")
        self.cle_archive = os.path.join(dossier, "secrets", "archive_rabin.json")

    def scrutateur(self, numero):
        return os.path.join(self.dossier, "secrets", "scrutateur_%d.json" % numero)

    def electeur(self, nom):
        return os.path.join(self.dossier, "cles", "%s.json" % nom)


# ---------------------------------------------------------------------------
# Lecture et écriture
# ---------------------------------------------------------------------------

def canon(objet):
    """Forme canonique : clés triées, aucun espace. Un objet = une seule suite d'octets."""
    return json.dumps(objet, sort_keys=True, separators=(",", ":")).encode("ascii")


def sans(objet, *champs):
    """Copie d'un dictionnaire sans certains champs."""
    return {cle: valeur for cle, valeur in objet.items() if cle not in champs}


def lire_octets(chemin):
    try:
        with open(chemin, "rb") as fichier:
            return fichier.read()
    except FileNotFoundError:
        raise ErreurVeriVote("fichier introuvable : %s" % chemin)
    except OSError as erreur:
        raise ErreurVeriVote("lecture impossible : %s (%s)" % (chemin, erreur))


def decoder_json(octets, quoi):
    """Octets -> objet Python. `quoi` sert à désigner la donnée dans le message d'erreur."""
    try:
        return json.loads(octets.decode("utf-8"))
    except UnicodeDecodeError:
        raise ErreurVeriVote("%s : octets illisibles (pas de l'UTF-8)" % quoi)
    except (ValueError, RecursionError):
        raise ErreurVeriVote("%s : JSON invalide (tronqué ou altéré)" % quoi)


def lire_json(chemin):
    return decoder_json(lire_octets(chemin), chemin)


def ecrire_octets(chemin, donnees):
    os.makedirs(os.path.dirname(chemin) or ".", exist_ok=True)
    with open(chemin, "wb") as fichier:
        fichier.write(donnees)


def ecrire_json(chemin, objet):
    ecrire_octets(chemin, json.dumps(objet, sort_keys=True, indent=1).encode("ascii") + b"\n")


# ---------------------------------------------------------------------------
# Vérification des entrées
# ---------------------------------------------------------------------------

def exiger(condition, message):
    """Si la condition est fausse, on s'arrête avec ce message."""
    if not condition:
        raise ErreurVeriVote(message)


def est_entier(valeur):
    """Vrai entier. (En Python, True est un int : on l'exclut explicitement.)"""
    return isinstance(valeur, int) and not isinstance(valeur, bool)


def est_liste_entiers(valeur, longueur):
    return (isinstance(valeur, list) and len(valeur) == longueur
            and all(est_entier(v) for v in valeur))


def exiger_champs(objet, champs, quoi):
    """Vérifie qu'un objet JSON contient les champs voulus, avec le bon type.

    `champs` associe un nom à un type : {"id": str, "p": int, "choix": list}
    """
    exiger(isinstance(objet, dict), "%s : objet JSON attendu" % quoi)
    for nom, type_attendu in champs.items():
        exiger(nom in objet, "%s : champ %s manquant" % (quoi, nom))
        valeur = objet[nom]
        bon_type = est_entier(valeur) if type_attendu is int else isinstance(valeur, type_attendu)
        exiger(bon_type, "%s : le champ %s n'a pas le bon type" % (quoi, nom))


# ---------------------------------------------------------------------------
# Signature d'objets JSON
# ---------------------------------------------------------------------------

def signer_json(dom, x, objet, champ="sig", ignorer=()):
    """Ajoute à l'objet sa signature DSA-GS, dans le champ indiqué."""
    message = canon(sans(objet, champ, *ignorer))
    objet[champ] = list(dsa_signer(dom, x, message))
    return objet


def signature_valide(dom, y, objet, champ="sig", ignorer=()):
    """Vérifie la signature contenue dans l'objet, avec la clé publique y."""
    if not est_liste_entiers(objet.get(champ), 2):
        return False
    r, s = objet[champ]
    return dsa_verifier(dom, y, canon(sans(objet, champ, *ignorer)), r, s)


# ---------------------------------------------------------------------------
# Mesure du temps
# ---------------------------------------------------------------------------

class Chrono:
    """Mesure la durée de chaque étape :  with chrono.etape("nom"): ..."""

    def __init__(self):
        self.temps = {}

    @contextmanager
    def etape(self, nom):
        debut = time.perf_counter()
        yield
        self.temps[nom] = self.temps.get(nom, 0) + time.perf_counter() - debut

    def lignes(self):
        return ["  %-42s %9.3f s" % (nom, duree) for nom, duree in self.temps.items()]
