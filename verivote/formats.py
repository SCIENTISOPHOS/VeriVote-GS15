"""
Formats de fichiers, encodage canonique, validation des entrees et signatures d'objets JSON.

Toute donnee signee ou hachee est d'abord mise sous FORME CANONIQUE :
JSON avec cles triees, separateurs "," et ":" sans espace, ASCII pur. Deux implementations
conformes produisent donc exactement les memes octets, donc les memes empreintes/signatures.
"""

import json
import os

from libgs15 import ErreurGS, dsa_signer, dsa_verifier


class ErreurVeriVote(Exception):
    """Erreur applicative avec un diagnostic lisible (jamais de plantage brut)."""


# ----------------------------------------------------------------------------- encodage

def canon(obj):
    """Encodage canonique d'un objet JSON en octets (cles triees, sans espaces, ASCII)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def contenu_sans(obj, *champs):
    """Copie superficielle de obj sans les champs indiques (ex. la signature elle-meme)."""
    return {k: v for k, v in obj.items() if k not in champs}


# ----------------------------------------------------------------------------- fichiers

def lire_json(chemin, quoi):
    """Lit un fichier JSON ; toute erreur devient une ErreurVeriVote explicite."""
    try:
        with open(chemin, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        raise ErreurVeriVote("%s : fichier introuvable (%s)" % (quoi, chemin))
    except UnicodeDecodeError:
        raise ErreurVeriVote("%s : fichier non UTF-8 / octets invalides (%s)" % (quoi, chemin))
    except json.JSONDecodeError as e:
        raise ErreurVeriVote("%s : JSON invalide (%s, ligne %d colonne %d)" % (quoi, e.msg, e.lineno, e.colno))
    except OSError as e:
        raise ErreurVeriVote("%s : lecture impossible (%s)" % (quoi, e))


def ecrire_json(chemin, obj):
    """Ecrit un JSON lisible (cles triees, indentation) ; le dossier est cree si besoin."""
    dossier = os.path.dirname(chemin)
    if dossier:
        os.makedirs(dossier, exist_ok=True)
    with open(chemin, "w", encoding="utf-8") as f:
        json.dump(obj, f, sort_keys=True, indent=1, ensure_ascii=False)
        f.write("\n")


def lire_octets(chemin, quoi):
    try:
        with open(chemin, "rb") as f:
            return f.read()
    except FileNotFoundError:
        raise ErreurVeriVote("%s : fichier introuvable (%s)" % (quoi, chemin))
    except OSError as e:
        raise ErreurVeriVote("%s : lecture impossible (%s)" % (quoi, e))


def ecrire_octets(chemin, donnees):
    dossier = os.path.dirname(chemin)
    if dossier:
        os.makedirs(dossier, exist_ok=True)
    with open(chemin, "wb") as f:
        f.write(donnees)


# ----------------------------------------------------------------------------- validation

def est_entier(v):
    """Vrai entier JSON (en Python, True/False sont des int : on les exclut)."""
    return isinstance(v, int) and not isinstance(v, bool)


def exiger_dict(obj, quoi):
    if not isinstance(obj, dict):
        raise ErreurVeriVote("%s : objet JSON attendu" % quoi)
    return obj


def exiger_champs(obj, champs, quoi):
    exiger_dict(obj, quoi)
    manquants = [c for c in champs if c not in obj]
    if manquants:
        raise ErreurVeriVote("%s : champ(s) manquant(s) %s" % (quoi, ", ".join(manquants)))


def exiger_entier(v, quoi, mini=None, maxi=None):
    if not est_entier(v):
        raise ErreurVeriVote("%s : entier attendu" % quoi)
    if mini is not None and v < mini:
        raise ErreurVeriVote("%s : entier hors bornes (< %d)" % (quoi, mini))
    if maxi is not None and v > maxi:
        raise ErreurVeriVote("%s : entier hors bornes (trop grand)" % quoi)
    return v


def exiger_chaine(v, quoi):
    if not isinstance(v, str) or not v:
        raise ErreurVeriVote("%s : chaine non vide attendue" % quoi)
    return v


def exiger_hex(v, nb_octets, quoi):
    exiger_chaine(v, quoi)
    try:
        b = bytes.fromhex(v)
    except ValueError:
        raise ErreurVeriVote("%s : hexadecimal invalide" % quoi)
    if len(b) != nb_octets:
        raise ErreurVeriVote("%s : %d octets attendus" % (quoi, nb_octets))
    return b


def exiger_signature(v, quoi):
    if not (isinstance(v, list) and len(v) == 2 and all(est_entier(x) for x in v)):
        raise ErreurVeriVote("%s : signature [r, s] attendue" % quoi)
    return v[0], v[1]


# ----------------------------------------------------------------------------- signatures d'objets

def signer_objet(dom, x, obj, champ="sig", exclus=()):
    """Signe canon(obj sans `champ` ni `exclus`) avec DSA-GS et range [r, s] dans obj[champ]."""
    message = canon(contenu_sans(obj, champ, *exclus))
    r, s = dsa_signer(dom, x, message)
    obj[champ] = [r, s]
    return obj


def verifier_objet(dom, y, obj, champ="sig", exclus=()):
    """Verifie la signature DSA-GS portee par obj[champ] ; ne leve jamais d'exception."""
    try:
        signature = exiger_signature(obj.get(champ), champ)
        message = canon(contenu_sans(obj, champ, *exclus))
        return dsa_verifier(dom, y, message, signature)
    except (ErreurVeriVote, ErreurGS, AttributeError, TypeError, ValueError):
        return False
