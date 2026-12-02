"""
Attaque 3 -- Graine faible du DRBG.

Scenario : l'appareil d'un electeur ("VICTIME") ensemence son DRBG-GS avec un nonce tire dans
un espace de 2^b valeurs seulement (b = 20 dans le sujet). Avec ce DRBG il genere sa cle DSA x
puis chiffre son bulletin (alea r). Le module de Blum n est public.

L'attaquant connait y = g^x (registre public). Pour chaque graine candidate il rejoue le DRBG,
calcule x' et teste g^x' = y. Une fois la graine trouvee, il PREDIT toute la suite :
  * les alea r du bulletin  -> il dechiffre le vote : b / h^r = g^v  (secret du vote brise) ;
  * la cle x                -> il forge un nouveau bulletin signe, compte comme "dernier bulletin".
L'audit reste vert : cryptographiquement, le faux bulletin est indiscernable d'un vrai.
"""

import argparse
import json
import os
import shutil
import tempfile
import time

import attaques  # noqa: F401
from libgs15 import DRBGGS, entier_vers_octets, expmod, generer_module_blum, inverse_mod
from verivote import protocole as P
from verivote.audit import auditer
from verivote.formats import ecrire_json, lire_json


def graine_faible(valeur):
    return entier_vers_octets(valeur, 3)          # nonce de 3 octets (< 2^24)


def main(argv=None):
    parseur = argparse.ArgumentParser(description="Graine faible du DRBG-GS")
    parseur.add_argument("--bits", type=int, default=16, help="taille de l'espace des graines (sujet : 20)")
    args = parseur.parse_args(argv)
    taille_espace = 1 << args.bits

    dossier = tempfile.mkdtemp(prefix="attaque3_")
    try:
        silence = lambda *a: None  # noqa: E731
        election, dom, _ = P.setup("Referendum", ["NON", "OUI"], ["E1", "E2", "E3"], dossier, journal=silence)
        n_blum, _, _ = generer_module_blum(256)            # module public du DRBG des appareils

        # ---------- la victime : DRBG ensemence avec une graine faible
        secret = int.from_bytes(os.urandom(4), "big") % taille_espace
        drbg_victime = DRBGGS(n=n_blum, nonce=graine_faible(secret))
        cle = P.generer_cle_electeur(election, dom, "VICTIME", drbg_victime)
        autorite = lire_json(P.chemin(dossier, "autorite"), "autorite")
        registre = lire_json(P.chemin(dossier, "registre"), "registre")
        registre["electeurs"].append(P.certifier(election, dom, autorite["x"], "VICTIME", cle["y"]))
        ecrire_json(P.chemin(dossier, "registre"), registre)
        bordereau = P.Bordereau(P.chemin(dossier, "board"), election["id"])
        bulletin = P.creer_bulletin(election, dom, cle, 1, bordereau.nb_lignes, drbg_victime)  # vote OUI
        num_victime, _ = bordereau.ajouter(bulletin)
        for e, c in (("E1", "NON"), ("E2", "NON"), ("E3", "OUI")):
            P.vote(dossier, P.chemin_cle_electeur(dossier, e), c, journal=silence)
        print("Election demo creee ; la victime a vote (ligne %d). Espace des graines : 2^%d."
              % (num_victime, args.bits))

        # ---------- l'attaquant : force brute sur la graine
        y_cible = cle["y"]
        debut = time.perf_counter()
        trouvee = None
        for candidat in range(taille_espace):
            essai = DRBGGS(n=n_blum, nonce=graine_faible(candidat))
            x = essai.entier_aleatoire(2, dom.q - 1)          # meme tirage que dsa_generer_cles
            if expmod(dom.g, x, dom.p) == y_cible:
                trouvee = candidat
                break
        duree = time.perf_counter() - debut
        nb_essais = (trouvee if trouvee is not None else taille_espace) + 1
        cout = duree / nb_essais
        print("Graine retrouvee : %s apres %d essais en %.1f s (%.0f microsecondes/essai)"
              % (trouvee, nb_essais, duree, cout * 1e6))
        print("Cout pire cas : 2^20 -> %.0f s ; 2^32 -> %.1f jours ; 2^128 -> hors de portee"
              % (cout * 2 ** 20, cout * 2 ** 32 / 86400))
        if trouvee is None:
            return

        # ---------- prediction de la suite : x puis les r du bulletin
        rejeu = DRBGGS(n=n_blum, nonce=graine_faible(trouvee))
        x_vole = rejeu.entier_aleatoire(2, dom.q - 1)
        ligne = json.loads(P.lire_lignes_board(P.chemin(dossier, "board"))[num_victime])
        vote_devine = None
        for j in range(len(election["choix"])):
            r = rejeu.entier_aleatoire(1, dom.q - 1)          # meme ordre que creer_bulletin
            assert expmod(dom.g, r, dom.p) == ligne["a"][j]
            g_v = ligne["b"][j] * inverse_mod(expmod(election["h"], r, dom.p), dom.p) % dom.p
            if g_v == dom.g:
                vote_devine = election["choix"][j]
        print("Alea r predits = a du bulletin : OK ; vote de la victime dechiffre : %s" % vote_devine)

        # ---------- falsification : nouveau bulletin signe avec la cle volee
        cle_volee = dict(cle, x=x_vole)
        faux = P.creer_bulletin(election, dom, cle_volee, 0, bordereau.nb_lignes, DRBGGS(n=n_blum))
        P.Bordereau(P.chemin(dossier, "board"), election["id"]).ajouter(faux)
        resultat, _ = P.tally(dossier, journal=silence)
        print("Bulletin forge (NON) depose au nom de VICTIME -> resultat NON=%d, OUI=%d" % tuple(resultat["T"]))
        rapport = auditer(dossier)
        print("Audit apres falsification : %s (attaque indetectable cryptographiquement)"
              % ("REUSSI" if rapport.succes else "ECHEC"))
        print("\nParade : graine d'au moins 128 bits d'entropie (os.urandom), re-seed regulier,")
        print("et ne jamais deriver cle de signature et alea de chiffrement d'un meme flux faible.")
    finally:
        shutil.rmtree(dossier, ignore_errors=True)


if __name__ == "__main__":
    main()
