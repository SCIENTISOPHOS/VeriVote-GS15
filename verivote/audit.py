"""
PHASE 6 -- Audit (gsaudit) : un observateur quelconque rejoue TOUT a partir des fichiers publics
et rend un verdict detaille, controle par controle : OK / ECHEC + cause.

L'audit n'utilise AUCUN secret, sauf (optionnellement) la cle privee d'archive pour verifier
le dechiffrement de l'archive.
"""

import os
import time

from libgs15 import (
    ErreurGS, cp_verifier, est_dans_sous_groupe, expmod, hash_gs, inverse_mod, verifier_domaine,
)
from verivote.formats import (
    ErreurVeriVote, canon, exiger_champs, exiger_entier, lire_json, lire_octets, verifier_objet,
)
from verivote.protocole import (
    analyser_bordereau, chemin, contenu_archive, lire_lignes_board, ouvrir_archive,
    produit_homomorphe, valider_election, valider_registre, verifier_chaine,
)


class Rapport:
    """Liste ordonnee de controles ; l'audit reussit ssi aucun controle n'est en ECHEC."""

    def __init__(self):
        self.controles = []          # (statut, intitule, detail)

    def ok(self, intitule, detail=""):
        self.controles.append(("OK", intitule, detail))

    def echec(self, intitule, cause):
        self.controles.append(("ECHEC", intitule, cause))

    def non_evalue(self, intitule, raison):
        self.controles.append(("NON EVALUE", intitule, raison))

    def verifier(self, condition, intitule, detail_ok, cause_echec):
        if condition:
            self.ok(intitule, detail_ok)
        else:
            self.echec(intitule, cause_echec)
        return condition

    @property
    def succes(self):
        return all(statut != "ECHEC" for statut, _, _ in self.controles)

    def texte(self):
        lignes = []
        for statut, intitule, detail in self.controles:
            lignes.append("[%-10s] %s%s" % (statut, intitule, (" : " + detail) if detail else ""))
        nb_echecs = sum(1 for s, _, _ in self.controles if s == "ECHEC")
        lignes.append("")
        lignes.append("VERDICT : %s (%d controles, %d echec(s))"
                      % ("AUDIT REUSSI" if self.succes else "AUDIT EN ECHEC", len(self.controles), nb_echecs))
        return "\n".join(lignes)


def auditer(dossier, chemin_cle_archive=None, fichiers=None):
    """Audit complet. `fichiers` permet de remplacer les chemins par defaut (election, board...)."""
    fichiers = dict(fichiers or {})
    f = {nom: fichiers.get(nom) or chemin(dossier, nom)
         for nom in ("election", "registre", "board", "resultat", "archive", "archivage")}
    rapport = Rapport()
    debut = time.perf_counter()

    # ------------------------------------------------------------------ 1. election.json
    try:
        election = lire_json(f["election"], "election.json")
        dom = valider_election(election)
    except ErreurVeriVote as e:
        rapport.echec("election.json lisible et bien forme", str(e))
        rapport.non_evalue("controles suivants", "impossibles sans parametres d'election")
        return rapport
    rapport.ok("election.json lisible et bien forme", "election %s, %d choix" % (election["id"], len(election["choix"])))
    rapport.verifier(verifier_objet(dom, election["y_autorite"], election, "sig_autorite"),
                     "signature de l'autorite sur election.json", "valide (DSA-GS)",
                     "signature invalide : parametres modifies ou mauvaise cle")
    ok_dom, msg_dom = verifier_domaine(dom)
    rapport.verifier(ok_dom, "parametres du domaine (p, q, g)", msg_dom, msg_dom)
    produit_h = 1
    for h_i in election["h_scrutateurs"]:
        produit_h = (produit_h * h_i) % dom.p
    rapport.verifier(produit_h == election["h"], "cle publique h = produit des h_i des scrutateurs",
                     "%d parts" % len(election["h_scrutateurs"]), "h ne correspond pas aux parts publiees")
    elements = [election["h"], election["y_autorite"]] + election["h_scrutateurs"]
    rapport.verifier(all(est_dans_sous_groupe(v, dom) for v in elements),
                     "h, h_i et y_autorite dans le sous-groupe G_q", "ok", "cle publique hors du sous-groupe")

    # ------------------------------------------------------------------ 2. registre
    registre_valide = None
    try:
        registre = lire_json(f["registre"], "registre.json")
        registre_valide, problemes = valider_registre(election, dom, registre)
        rapport.verifier(not problemes, "certifications du registre (signatures de l'autorite)",
                         "%d electeurs certifies" % len(registre_valide), " ; ".join(problemes[:5]))
    except ErreurVeriVote as e:
        rapport.echec("registre.json", str(e))

    # ------------------------------------------------------------------ 3. bordereau
    objets = h_final = None
    try:
        lignes = lire_lignes_board(f["board"])
        objets, h_final = verifier_chaine(lignes, election["id"])
        rapport.ok("chaine de hachage du bordereau", "%d lignes, h final = %s" % (len(objets), h_final.hex()))
    except ErreurVeriVote as e:
        rapport.echec("chaine de hachage du bordereau", str(e))

    retenus = exclusions = None
    if objets is not None and registre_valide is not None:
        retenus, exclusions = analyser_bordereau(objets, election, dom, registre_valide)
        motifs = {}
        for e in exclusions:
            cle = e["motif"].split(" (")[0]
            motifs[cle] = motifs.get(cle, 0) + 1
        rapport.ok("re-validation de chaque bulletin (format, groupe, signature, doublons)",
                   "%d retenus, %d exclus %s" % (len(retenus), len(exclusions), motifs if motifs else ""))
    else:
        rapport.non_evalue("re-validation des bulletins", "bordereau ou registre inutilisable")

    # ------------------------------------------------------------------ 4. proces-verbal
    resultat = None
    try:
        resultat = lire_json(f["resultat"], "resultat.json")
        exiger_champs(resultat, ["election", "choix", "A", "B", "T", "nb_lignes", "nb_retenus", "retenus",
                                 "exclusions", "h_board", "partiels", "sig"], "resultat.json")
    except ErreurVeriVote as e:
        rapport.echec("resultat.json lisible et bien forme", str(e))
        resultat = None
    if resultat is not None:
        rapport.verifier(verifier_objet(dom, election["y_autorite"], resultat, "sig"),
                         "signature de l'autorite sur le PV (resultat.json)", "valide",
                         "signature invalide : PV modifie apres signature")
        rapport.verifier(resultat["election"] == election["id"] and resultat["choix"] == election["choix"],
                         "PV relatif a cette election", "ok", "identifiant ou choix differents")
        if h_final is not None:
            rapport.verifier(resultat["h_board"] == h_final.hex() and resultat["nb_lignes"] == len(objets),
                             "empreinte du bordereau signee dans le PV",
                             "h_board identique (%d lignes)" % len(objets),
                             "le bordereau publie (%d lignes, h=%s...) differe de celui depouille "
                             "(%s lignes, h=%s...) : lignes ajoutees, supprimees ou bordereau recalcule"
                             % (len(objets), h_final.hex()[:12], resultat["nb_lignes"], str(resultat["h_board"])[:12]))
        if retenus is not None:
            rapport.verifier(resultat["retenus"] == retenus and resultat["exclusions"] == exclusions
                             and resultat["nb_retenus"] == len(retenus),
                             "liste des bulletins retenus / exclusions publiee",
                             "identique au recalcul", "le PV ne retient pas les memes bulletins que le recalcul")
        else:
            rapport.non_evalue("liste des bulletins retenus / exclusions", "bordereau inutilisable")
        _verifier_calculs(rapport, election, dom, objets, retenus, resultat)

    # ------------------------------------------------------------------ 5. archive
    _verifier_archive(rapport, election, dom, f, chemin_cle_archive)
    rapport.ok("duree de l'audit", "%.2f s" % (time.perf_counter() - debut))
    return rapport


def _verifier_calculs(rapport, election, dom, objets, retenus, resultat):
    """Produit homomorphe, preuves de Chaum-Pedersen, combinaison et BSGS.

    Deux familles de controles bien separees :
      * le PV est-il COHERENT AVEC LE BORDEREAU ? (A, B) publies = produit des bulletins retenus ;
      * le PV est-il COHERENT AVEC LUI-MEME ? preuves CP calculees sur les (A, B) publies,
        puis g^T = B / prod d_i. Ainsi une alteration du bordereau n'est pas confondue avec
        une fraude des scrutateurs, et inversement.
    """
    k = len(election["choix"])
    try:
        A, B = resultat["A"], resultat["B"]
        for nom, valeurs in (("A", A), ("B", B)):
            if not (isinstance(valeurs, list) and len(valeurs) == k
                    and all(est_dans_sous_groupe(v, dom) for v in valeurs)):
                rapport.echec("(A, B) du PV", "%s : liste de %d elements de G_q attendue" % (nom, k))
                return
        if retenus is not None:
            A_calc, B_calc = produit_homomorphe(objets, retenus, election, dom)
            rapport.verifier(A == A_calc and B == B_calc,
                             "produit homomorphe (A_j, B_j) recalcule depuis le bordereau",
                             "identique au PV pour les %d choix" % k,
                             "(A, B) du PV different du produit des bulletins retenus")
        else:
            rapport.non_evalue("produit homomorphe recalcule", "bordereau inutilisable")
        partiels = resultat["partiels"]
        if not isinstance(partiels, list) or len(partiels) != len(election["h_scrutateurs"]):
            rapport.echec("dechiffrements partiels", "nombre de scrutateurs incorrect")
            return
        preuves_ok = True
        for i, partiel in enumerate(partiels):
            h_i = election["h_scrutateurs"][i]
            if (not isinstance(partiel, dict) or partiel.get("scrutateur") != i + 1
                    or not isinstance(partiel.get("d"), list) or len(partiel["d"]) != k
                    or not isinstance(partiel.get("preuves"), list) or len(partiel["preuves"]) != k):
                preuves_ok = False
                rapport.echec("dechiffrement partiel du scrutateur %d" % (i + 1), "format invalide")
                continue
            for j in range(k):
                if not cp_verifier(dom, h_i, A[j], partiel["d"][j], partiel["preuves"][j]):
                    preuves_ok = False
                    rapport.echec("preuve de Chaum-Pedersen scrutateur %d choix %d" % (i + 1, j),
                                  "log_g(h_i) != log_A(d) : dechiffrement partiel faux")
        if preuves_ok:
            rapport.ok("preuves de dechiffrement de Chaum-Pedersen",
                       "%d scrutateurs x %d choix verifies" % (len(partiels), k))
        else:
            return
        T = resultat["T"]
        N = exiger_entier(resultat["nb_retenus"], "nb_retenus", 0)
        if not (isinstance(T, list) and len(T) == k):
            rapport.echec("resultat T", "format invalide")
            return
        coherent = True
        for j in range(k):
            exiger_entier(T[j], "T[%d]" % j, 0, N)
            produit_d = 1
            for partiel in partiels:
                produit_d = (produit_d * partiel["d"][j]) % dom.p
            if expmod(dom.g, T[j], dom.p) != (B[j] * inverse_mod(produit_d, dom.p)) % dom.p:
                coherent = False
                rapport.echec("resultat du choix %s" % election["choix"][j],
                              "g^T != B / prod d_i : total publie faux")
        if coherent:
            rapport.ok("g^T_j = B_j / prod_i d_ij pour chaque choix",
                       ", ".join("%s=%d" % (c, t) for c, t in zip(election["choix"], T)))
            rapport.verifier(sum(T) == N, "somme des voix = nombre de bulletins retenus",
                             "%d = %d" % (sum(T), N),
                             "%d != %d : au moins un bulletin chiffre une valeur hors de {0,1}" % (sum(T), N))
    except (ErreurVeriVote, ErreurGS, KeyError, TypeError, IndexError) as e:
        rapport.echec("verification des calculs du PV", "donnees invalides : %s" % e)


def _verifier_archive(rapport, election, dom, f, chemin_cle_archive):
    if not os.path.exists(f["archivage"]):
        rapport.non_evalue("archivage", "archivage.json absent (phase 5 non effectuee)")
        return
    try:
        archivage = lire_json(f["archivage"], "archivage.json")
        exiger_champs(archivage, ["election", "empreinte_archive", "taille", "enveloppe_rabin",
                                  "empreinte_board", "empreinte_resultat", "sig"], "archivage.json")
    except ErreurVeriVote as e:
        rapport.echec("archivage.json", str(e))
        return
    rapport.verifier(verifier_objet(dom, election["y_autorite"], archivage, "sig")
                     and archivage["election"] == election["id"],
                     "signature de l'autorite sur archivage.json", "valide", "signature ou election invalide")
    try:
        donnees = lire_octets(f["archive"], "archive.bin")
    except ErreurVeriVote as e:
        rapport.echec("archive.bin", str(e))
        return
    rapport.verifier(hash_gs(donnees).hex() == archivage["empreinte_archive"] and len(donnees) == archivage["taille"],
                     "empreinte et taille de archive.bin", "%d octets, empreinte conforme" % len(donnees),
                     "archive.bin ne correspond pas a archivage.json (alteree ou tronquee)")
    try:
        octets_board = lire_octets(f["board"], "board.jsonl")
        octets_resultat = lire_octets(f["resultat"], "resultat.json")
        rapport.verifier(hash_gs(octets_board).hex() == archivage["empreinte_board"]
                         and hash_gs(octets_resultat).hex() == archivage["empreinte_resultat"],
                         "archive relative au bordereau et au PV publies", "empreintes identiques",
                         "bordereau ou PV modifie depuis l'archivage")
    except ErreurVeriVote as e:
        rapport.echec("fichiers archives", str(e))
        return
    if chemin_cle_archive is None:
        rapport.non_evalue("dechiffrement de l'archive", "cle privee d'archive non fournie (--cle-archive)")
        return
    try:
        cle = lire_json(chemin_cle_archive, "cle d'archive")
        exiger_champs(cle, ["p", "q"], "cle d'archive")
        contenu = ouvrir_archive(donnees, archivage, cle)
        attendu = contenu_archive(octets_board.decode("utf-8"), octets_resultat.decode("utf-8"))
        rapport.verifier(canon(contenu) == attendu,
                         "dechiffrement de l'archive (Rabin-GS + HMAC-GS + AES-GS-CTR)",
                         "enveloppe ouverte, HMAC valide, contenu identique aux fichiers publies",
                         "contenu dechiffre different du bordereau/PV")
    except (ErreurVeriVote, UnicodeDecodeError) as e:
        rapport.echec("dechiffrement de l'archive", str(e))
