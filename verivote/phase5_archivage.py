"""
PHASE 5 - L'archivage (commande archive).

Le bordereau et le procès-verbal sont chiffrés ensemble dans archive.bin avec une clé
AES tirée au hasard. Cette clé est elle-même enveloppée par Rabin-GS : seul le
détenteur de la clé d'archive peut la retrouver. archivage.json décrit le tout.

    archive.bin = nonce (8 octets) || texte chiffré (AES-GS-CTR) || HMAC (16 octets)
"""

from libgs15 import (
    ErreurGS, aes_ctr, egalite_sure, hash_gs, hmac_gs, kdf_gs, rabin_envelopper, rabin_ouvrir,
)
from verivote.formats import (
    Chrono, ErreurVeriVote, canon, decoder_json, ecrire_json, ecrire_octets, exiger,
    exiger_champs, lire_octets, signer_json,
)
from verivote.phase1_creation import charger_election, charger_secret, nouveau_drbg


def chiffrer_authentifie(cle, nonce, clair):
    """Chiffre, puis calcule un HMAC du chiffré (bonus : mode authentifié)."""
    cle_mac = kdf_gs(cle + b"GS15-archive-MAC", 16)       # une clé différente pour le HMAC
    chiffre = aes_ctr(cle, nonce, clair)
    return nonce + chiffre + hmac_gs(cle_mac, nonce + chiffre)


def dechiffrer_authentifie(cle, donnees):
    """Vérifie d'abord le HMAC ; ne déchiffre que s'il est correct."""
    exiger(len(donnees) >= 24, "archive.bin : fichier tronqué")
    nonce, chiffre, mac = donnees[:8], donnees[8:-16], donnees[-16:]
    cle_mac = kdf_gs(cle + b"GS15-archive-MAC", 16)
    exiger(egalite_sure(mac, hmac_gs(cle_mac, nonce + chiffre)),
           "archive.bin : HMAC incorrect (archive modifiée)")
    return aes_ctr(cle, nonce, chiffre)


def contenu_a_archiver(chemins):
    """Le texte clair de l'archive : le bordereau et le procès-verbal, réunis."""
    try:
        return canon({"board.jsonl": lire_octets(chemins.board).decode("utf-8"),
                      "resultat.json": lire_octets(chemins.resultat).decode("utf-8")})
    except UnicodeDecodeError:
        raise ErreurVeriVote("bordereau ou procès-verbal illisible (pas de l'UTF-8)")


def archiver(chemins, afficher=print):
    """Commande archive : écrit archive.bin et archivage.json."""
    election, dom = charger_election(chemins.election)
    autorite = charger_secret(chemins.autorite, election, {"x": int})
    clair = contenu_a_archiver(chemins)
    chrono = Chrono()
    drbg = nouveau_drbg(election["mode"])
    with chrono.etape("chiffrement et HMAC"):
        cle, nonce = drbg.octets(16), drbg.octets(8)
        donnees = chiffrer_authentifie(cle, nonce, clair)
    with chrono.etape("enveloppe Rabin"):
        enveloppe = rabin_envelopper(cle, election["n_archive"])
    with chrono.etape("empreintes et signature"):
        archivage = {
            "election": election["id"],
            "format": "nonce(8) || AES-GS-128-CTR(contenu) || HMAC-GS(16)",
            "taille": len(donnees),
            "enveloppe_rabin": enveloppe,
            "empreinte_archive": hash_gs(donnees).hex(),
            "empreinte_board": hash_gs(lire_octets(chemins.board)).hex(),
            "empreinte_resultat": hash_gs(lire_octets(chemins.resultat)).hex(),
        }
        signer_json(dom, autorite["x"], archivage)
    ecrire_octets(chemins.archive, donnees)
    ecrire_json(chemins.archivage, archivage)
    afficher("Archive de %d octets écrite dans %s" % (len(donnees), chemins.archive))
    return archivage, chrono


def ouvrir_archive(donnees, archivage, cle_archive):
    """Retrouve le texte clair de l'archive, avec la clé secrète (p, q) de Rabin."""
    exiger_champs(archivage, {"enveloppe_rabin": int}, "archivage.json")
    exiger_champs(cle_archive, {"p": int, "q": int}, "clé d'archive")
    try:
        cle = rabin_ouvrir(archivage["enveloppe_rabin"], cle_archive["p"], cle_archive["q"])
    except ErreurGS as erreur:
        raise ErreurVeriVote(str(erreur))
    return dechiffrer_authentifie(cle, donnees)


def extraire_archive(chemins, chemin_cle, dossier_sortie, afficher=print):
    """Commande ouvrir-archive : déchiffre et réécrit les deux fichiers d'origine."""
    election, _ = charger_election(chemins.election)
    cle_archive = charger_secret(chemin_cle, election, {"p": int, "q": int})
    archivage = decoder_json(lire_octets(chemins.archivage), "archivage.json")
    contenu = decoder_json(ouvrir_archive(lire_octets(chemins.archive), archivage, cle_archive),
                           "contenu de l'archive")
    exiger_champs(contenu, {"board.jsonl": str, "resultat.json": str}, "contenu de l'archive")
    for nom in ("board.jsonl", "resultat.json"):
        chemin = "%s/%s" % (dossier_sortie, nom)
        ecrire_octets(chemin, contenu[nom].encode("utf-8"))
        afficher("Fichier restitué : %s" % chemin)
