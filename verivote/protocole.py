"""
Protocole VeriVote-GS : les 5 premieres phases (mise en place, vote, bordereau,
depouillement, archivage). La phase 6 (audit) est dans audit.py.

Organisation des fichiers d'une election (dossier `data/` par defaut) :

    PUBLICS                               SECRETS (chacun chez son detenteur)
    election.json   parametres signes     secrets/autorite.json        cle DSA de l'autorite
    registre.json   electeurs certifies   secrets/scrutateur_<i>.json  part x_i de la cle ElGamal
    board.jsonl     bordereau chaine      secrets/archive_rabin.json   cle privee Rabin (p, q)
    resultat.json   proces-verbal signe   cles/<electeur>.json         cle DSA de chaque electeur
    archive.bin     archive chiffree
    archivage.json  description signee de l'archive
"""

import json
import os
import time

from libgs15 import (
    DRBGGS, Domaine, ErreurGS, aes_gs_ctr, bsgs, cp_prouver, dsa_generer_cles, dsa_signer,
    dsa_verifier, egalite_temps_constant, elgamal_chiffrer, elgamal_generer_cles,
    elgamal_produit, est_dans_sous_groupe, expmod, generer_domaine, hash_gs, hmac_gs,
    inverse_mod, kdf_gs, rabin_envelopper, rabin_generer_cles, rabin_ouvrir,
)
from verivote.formats import (
    ErreurVeriVote, canon, contenu_sans, ecrire_json, ecrire_octets, est_entier,
    exiger_champs, exiger_chaine, exiger_entier, exiger_hex, exiger_signature,
    lire_json, lire_octets, signer_objet, verifier_objet,
)

# Tailles des parametres selon le mode (en bits)
MODES = {
    "demo":       {"bits_p": 128,  "bits_rabin": 256,  "bits_drbg": 256},
    "production": {"bits_p": 1024, "bits_rabin": 1024, "bits_drbg": 1024},
}

NOMS = {
    "election": "election.json", "registre": "registre.json", "board": "board.jsonl",
    "resultat": "resultat.json", "archive": "archive.bin", "archivage": "archivage.json",
    "autorite": os.path.join("secrets", "autorite.json"),
    "archive_rabin": os.path.join("secrets", "archive_rabin.json"),
}


def chemin(dossier, nom):
    return os.path.join(dossier, NOMS[nom])


def chemin_scrutateur(dossier, i):
    return os.path.join(dossier, "secrets", "scrutateur_%d.json" % i)


def chemin_cle_electeur(dossier, electeur):
    return os.path.join(dossier, "cles", "%s.json" % electeur)


class Chrono:
    """Petit utilitaire de mesure des temps de calcul par etape."""

    def __init__(self):
        self.mesures = {}

    def mesurer(self, nom, fonction, *args, **kwargs):
        debut = time.perf_counter()
        resultat = fonction(*args, **kwargs)
        self.mesures[nom] = self.mesures.get(nom, 0.0) + time.perf_counter() - debut
        return resultat


# =============================================================================
# Chargement et validation des fichiers publics
# =============================================================================

def valider_election(election):
    """Verifie la STRUCTURE d'election.json et renvoie le Domaine (p, q, g).

    (La signature et la qualite cryptographique des parametres sont verifiees par l'audit.)
    """
    exiger_champs(election, ["id", "question", "choix", "p", "q", "g", "h", "h_scrutateurs",
                             "y_autorite", "n_archive", "mode", "sig_autorite"], "election.json")
    exiger_hex(election["id"], 8, "election.json/id")
    exiger_chaine(election["question"], "election.json/question")
    choix = election["choix"]
    if not (isinstance(choix, list) and len(choix) >= 2 and all(isinstance(c, str) and c for c in choix)
            and len(set(choix)) == len(choix)):
        raise ErreurVeriVote("election.json/choix : liste d'au moins 2 choix distincts attendue")
    p = exiger_entier(election["p"], "election.json/p", 7, 1 << 4096)
    q = exiger_entier(election["q"], "election.json/q", 3, p)
    g = exiger_entier(election["g"], "election.json/g", 2, p - 1)
    exiger_entier(election["h"], "election.json/h", 2, p - 1)
    exiger_entier(election["y_autorite"], "election.json/y_autorite", 2, p - 1)
    exiger_entier(election["n_archive"], "election.json/n_archive", 1 << 192)
    hs = election["h_scrutateurs"]
    if not (isinstance(hs, list) and hs):
        raise ErreurVeriVote("election.json/h_scrutateurs : liste non vide attendue")
    for i, h_i in enumerate(hs):
        exiger_entier(h_i, "election.json/h_scrutateurs[%d]" % i, 2, p - 1)
    exiger_signature(election["sig_autorite"], "election.json/sig_autorite")
    return Domaine(p, q, g)


def charger_election(chemin_election):
    election = lire_json(chemin_election, "election.json")
    return election, valider_election(election)


def message_certificat(id_election, electeur, y):
    """Message signe par l'autorite pour certifier la cle publique d'un electeur."""
    return canon({"election": id_election, "electeur": electeur, "y": y})


def certifier(election, dom, x_autorite, electeur, y):
    """Entree de registre : (electeur, y) + certificat = signature de l'autorite."""
    r, s = dsa_signer(dom, x_autorite, message_certificat(election["id"], electeur, y))
    return {"electeur": electeur, "y": y, "cert": [r, s]}


def valider_registre(election, dom, registre):
    """Renvoie ({electeur: y} pour les entrees correctement certifiees, [problemes])."""
    exiger_champs(registre, ["election", "electeurs"], "registre.json")
    if registre["election"] != election["id"]:
        raise ErreurVeriVote("registre.json : identifiant d'election different")
    if not isinstance(registre["electeurs"], list):
        raise ErreurVeriVote("registre.json/electeurs : liste attendue")
    valides, problemes = {}, []
    for i, entree in enumerate(registre["electeurs"]):
        try:
            exiger_champs(entree, ["electeur", "y", "cert"], "registre[%d]" % i)
            electeur = exiger_chaine(entree["electeur"], "registre[%d]/electeur" % i)
            y = exiger_entier(entree["y"], "registre[%d]/y" % i, 2, dom.p - 1)
            sig = exiger_signature(entree["cert"], "registre[%d]/cert" % i)
        except ErreurVeriVote as e:
            problemes.append(str(e))
            continue
        if electeur in valides:
            problemes.append("registre : electeur %s inscrit deux fois" % electeur)
            continue
        if not est_dans_sous_groupe(y, dom):
            problemes.append("registre : cle de %s hors du sous-groupe" % electeur)
            continue
        if not dsa_verifier(dom, election["y_autorite"],
                            message_certificat(election["id"], electeur, y), sig):
            problemes.append("registre : certificat de %s invalide" % electeur)
            continue
        valides[electeur] = y
    return valides, problemes


# =============================================================================
# PHASE 1 -- Mise en place
# =============================================================================

def generer_cle_electeur(election, dom, electeur, drbg):
    """Ce que fait l'electeur chez lui : un couple DSA-GS dans le domaine de l'election."""
    x, y = dsa_generer_cles(dom, drbg)
    return {"election": election["id"], "electeur": electeur, "x": x, "y": y}


def setup(question, choix, electeurs, dossier, mode="demo", nb_scrutateurs=3, journal=print):
    """Cree une election complete dans `dossier` ; renvoie les temps de calcul mesures."""
    if mode not in MODES:
        raise ErreurVeriVote("mode inconnu : %s" % mode)
    if len(set(electeurs)) != len(electeurs):
        raise ErreurVeriVote("liste d'electeurs : identifiants en double")
    if nb_scrutateurs < 1:
        raise ErreurVeriVote("il faut au moins un scrutateur")
    tailles = MODES[mode]
    chrono = Chrono()

    # Generateur d'alea de l'autorite (BBS modifie, module de Blum genere a la volee)
    drbg = chrono.mesurer("DRBG (module de Blum)", DRBGGS, bits_module=tailles["bits_drbg"])
    # Domaine commun ElGamal/DSA : premier sur p = 2q + 1 et generateur g d'ordre q
    dom = chrono.mesurer("premier sur p + generateur g", generer_domaine, tailles["bits_p"], drbg)
    # Cle de signature de l'autorite
    x_aut, y_aut = chrono.mesurer("cle DSA autorite", dsa_generer_cles, dom, drbg)
    # Cle de depouillement repartie additivement : x = x_1 + ... + x_k, h = h_1 * ... * h_k
    parts = [chrono.mesurer("cles ElGamal scrutateurs", elgamal_generer_cles, dom, drbg)
             for _ in range(nb_scrutateurs)]
    h = 1
    for _, h_i in parts:
        h = (h * h_i) % dom.p
    # Cle d'archive Rabin (detenue par un tiers archiviste)
    n_arch, p_arch, q_arch = chrono.mesurer("cle Rabin archive", rabin_generer_cles, tailles["bits_rabin"])

    election = {
        "id": drbg.octets(8).hex(),
        "question": question,
        "choix": list(choix),
        "mode": mode,
        "p": dom.p, "q": dom.q, "g": dom.g,
        "h": h,
        "h_scrutateurs": [h_i for _, h_i in parts],
        "y_autorite": y_aut,
        "n_archive": n_arch,
    }
    signer_objet(dom, x_aut, election, "sig_autorite")
    ecrire_json(chemin(dossier, "election"), election)
    ecrire_json(chemin(dossier, "autorite"), {"election": election["id"], "x": x_aut, "y": y_aut})
    for i, (x_i, h_i) in enumerate(parts, start=1):
        ecrire_json(chemin_scrutateur(dossier, i), {"election": election["id"], "indice": i, "x": x_i, "h": h_i})
    ecrire_json(chemin(dossier, "archive_rabin"), {"election": election["id"], "n": n_arch, "p": p_arch, "q": q_arch})

    # Electeurs : chacun genere sa cle (ici simule sur la meme machine), l'autorite certifie
    entrees = []
    for electeur in electeurs:
        cle = chrono.mesurer("cles DSA electeurs", generer_cle_electeur, election, dom, electeur, drbg)
        ecrire_json(chemin_cle_electeur(dossier, electeur), cle)
        entrees.append(chrono.mesurer("certifications", certifier, election, dom, x_aut, electeur, cle["y"]))
    ecrire_json(chemin(dossier, "registre"), {"election": election["id"], "electeurs": entrees})
    # Bordereau vide (fichier a ajout seul)
    ecrire_octets(chemin(dossier, "board"), b"")
    journal("Election %s creee (%s) : p de %d bits, %d scrutateurs, %d electeurs certifies"
            % (election["id"], mode, dom.p.bit_length(), nb_scrutateurs, len(electeurs)))
    return election, dom, chrono.mesures


def keygen(dossier, electeur, journal=print):
    """Ajoute un electeur : generation de sa cle + certification par l'autorite."""
    election, dom = charger_election(chemin(dossier, "election"))
    autorite = lire_json(chemin(dossier, "autorite"), "secrets/autorite.json")
    registre = lire_json(chemin(dossier, "registre"), "registre.json")
    if any(isinstance(e, dict) and e.get("electeur") == electeur for e in registre.get("electeurs", [])):
        raise ErreurVeriVote("l'electeur %s est deja inscrit" % electeur)
    drbg = DRBGGS(bits_module=MODES[election["mode"]]["bits_drbg"])
    debut = time.perf_counter()
    cle = generer_cle_electeur(election, dom, electeur, drbg)
    duree = time.perf_counter() - debut
    ecrire_json(chemin_cle_electeur(dossier, electeur), cle)
    registre["electeurs"].append(certifier(election, dom, autorite["x"], electeur, cle["y"]))
    ecrire_json(chemin(dossier, "registre"), registre)
    journal("Cle DSA de %s generee en %.3f s et certifiee -> %s"
            % (electeur, duree, chemin_cle_electeur(dossier, electeur)))
    return cle


# =============================================================================
# PHASES 2 et 3 -- Vote et bordereau chaine
# =============================================================================

def creer_bulletin(election, dom, cle_electeur, indice_choix, num, drbg):
    """Bulletin = k chiffres ElGamal (un par choix, 1 pour le choix retenu, 0 ailleurs), signe.

    `num` est la position de la ligne dans le bordereau : signee, elle empeche le rejeu.
    """
    k = len(election["choix"])
    if not 0 <= indice_choix < k:
        raise ErreurVeriVote("choix invalide")
    a, b = [], []
    for j in range(k):
        v = 1 if j == indice_choix else 0
        a_j, b_j = elgamal_chiffrer(dom, election["h"], v, drbg)
        a.append(a_j)
        b.append(b_j)
    bulletin = {"a": a, "b": b, "electeur": cle_electeur["electeur"],
                "election": election["id"], "num": num}
    return signer_objet(dom, cle_electeur["x"], bulletin, "sig", exclus=("h",))


def h0(id_election):
    """Ancre de la chaine : h_0 = H("DEBUT" || id election)."""
    return hash_gs(b"DEBUT" + id_election.encode("ascii"))


def empreinte_ligne(h_precedent, ligne):
    """h_i = H(h_{i-1} || bulletin_i) ou bulletin_i = forme canonique de la ligne sans le champ h."""
    return hash_gs(h_precedent + canon(contenu_sans(ligne, "h")))


def lire_lignes_board(chemin_board):
    """Lignes brutes du bordereau (texte), sans les lignes vides finales."""
    donnees = lire_octets(chemin_board, "board.jsonl")
    try:
        texte = donnees.decode("utf-8")
    except UnicodeDecodeError:
        raise ErreurVeriVote("board.jsonl : octets non UTF-8 (fichier altere ou tronque)")
    lignes = texte.split("\n")
    while lignes and lignes[-1] == "":
        lignes.pop()
    return lignes


def verifier_chaine(lignes, id_election):
    """Rejoue la chaine de hachage. Renvoie (objets, h_final) ou leve ErreurVeriVote precise."""
    h = h0(id_election)
    objets = []
    for i, texte in enumerate(lignes):
        try:
            ligne = json.loads(texte)
        except ValueError:
            raise ErreurVeriVote("chaine rompue ligne %d : JSON illisible (ligne tronquee ou alteree)" % i)
        if not isinstance(ligne, dict) or not isinstance(ligne.get("h"), str):
            raise ErreurVeriVote("chaine rompue ligne %d : champ h absent" % i)
        if ligne["h"] != h.hex():
            raise ErreurVeriVote("chaine rompue ligne %d : h = %s... attendu %s... (soit la ligne %d a ete "
                                 "modifiee ou supprimee, soit la ligne %d a ete deplacee ou inseree)"
                                 % (i, ligne["h"][:12], h.hex()[:12], i - 1, i))
        try:
            h = empreinte_ligne(h, ligne)
        except (TypeError, ValueError):
            raise ErreurVeriVote("chaine rompue ligne %d : contenu non encodable" % i)
        objets.append(ligne)
    return objets, h


class Bordereau:
    """Bordereau a ajout seul (append-only) : chaque ligne porte l'empreinte de la precedente.

    A l'ouverture, toute la chaine est rejouee ; ensuite on ne garde que la derniere empreinte
    en memoire, ce qui rend l'ajout en O(1).
    """

    def __init__(self, chemin_board, id_election):
        self.chemin = chemin_board
        self.id_election = id_election
        if not os.path.exists(chemin_board):
            ecrire_octets(chemin_board, b"")
        lignes = lire_lignes_board(chemin_board)
        _, self.h_courant = verifier_chaine(lignes, id_election)
        self.nb_lignes = len(lignes)

    def ajouter(self, contenu):
        """Ajoute une ligne (n'importe quel objet JSON : l'urne n'a pas a filtrer).

        Renvoie (numero de ligne, recu = h_i en hexadecimal).
        """
        ligne = dict(contenu)
        ligne["h"] = self.h_courant.hex()
        with open(self.chemin, "ab") as f:
            f.write(canon(ligne) + b"\n")
        num = self.nb_lignes
        self.h_courant = empreinte_ligne(self.h_courant, ligne)
        self.nb_lignes += 1
        return num, self.h_courant.hex()


def vote(dossier, chemin_cles, nom_choix, journal=print):
    """Commande `vote` : chiffre, signe et depose le bulletin ; affiche le recu."""
    election, dom = charger_election(chemin(dossier, "election"))
    cle = lire_json(chemin_cles, "fichier de cles electeur")
    exiger_champs(cle, ["election", "electeur", "x", "y"], "cles electeur")
    if cle["election"] != election["id"]:
        raise ErreurVeriVote("ces cles appartiennent a une autre election")
    if nom_choix not in election["choix"]:
        raise ErreurVeriVote("choix '%s' inconnu ; choix possibles : %s" % (nom_choix, ", ".join(election["choix"])))
    bordereau = Bordereau(chemin(dossier, "board"), election["id"])
    drbg = DRBGGS(bits_module=MODES[election["mode"]]["bits_drbg"])
    debut = time.perf_counter()
    bulletin = creer_bulletin(election, dom, cle, election["choix"].index(nom_choix), bordereau.nb_lignes, drbg)
    duree = time.perf_counter() - debut
    num, recu = bordereau.ajouter(bulletin)
    journal("Bulletin de %s depose ligne %d (chiffrement + signature en %.3f s)" % (cle["electeur"], num, duree))
    journal("Recu (empreinte de votre ligne) : %s" % recu)
    return num, recu


# =============================================================================
# Analyse des bulletins (partagee par le depouillement et l'audit)
# =============================================================================

CHAMPS_BULLETIN = {"a", "b", "electeur", "election", "num", "sig", "h"}


def motif_rejet(ligne, num_attendu, election, dom, registre_valide):
    """Renvoie None si le bulletin est valide, sinon le motif d'exclusion (texte).

    Ordre des controles : format (champs et types) -> election -> numero -> inscription
    -> appartenance au groupe -> signature. Le premier controle en echec donne le motif.
    """
    # 1. Format : exactement les champs attendus, avec les bons types
    if not isinstance(ligne, dict) or set(ligne) != CHAMPS_BULLETIN:
        return "format invalide (champs attendus : %s)" % ", ".join(sorted(CHAMPS_BULLETIN))
    k = len(election["choix"])
    if not isinstance(ligne["electeur"], str) or not isinstance(ligne["election"], str):
        return "format invalide (electeur et election doivent etre des chaines)"
    if not est_entier(ligne["num"]):
        return "format invalide (num doit etre un entier)"
    for champ in ("a", "b"):
        valeurs = ligne[champ]
        if not isinstance(valeurs, list) or len(valeurs) != k or not all(est_entier(v) for v in valeurs):
            return "format invalide (%s doit etre une liste de %d entiers)" % (champ, k)
    sig = ligne["sig"]
    if not (isinstance(sig, list) and len(sig) == 2 and all(est_entier(v) for v in sig)):
        return "format invalide (sig doit etre [r, s])"
    # 2. Semantique
    if ligne["election"] != election["id"]:
        return "bulletin d'une autre election"
    if ligne["num"] != num_attendu:
        return "numero incoherent (rejeu ou deplacement d'un bulletin)"
    electeur = ligne["electeur"]
    if electeur not in registre_valide:
        return "electeur non inscrit ou non certifie"
    for champ in ("a", "b"):
        if not all(est_dans_sous_groupe(v, dom) for v in ligne[champ]):
            return "chiffre hors du groupe G_q (champ %s)" % champ
    if not verifier_objet(dom, registre_valide[electeur], ligne, "sig", exclus=("h",)):
        return "signature invalide"
    return None


def analyser_bordereau(lignes, election, dom, registre_valide):
    """Applique la politique de depouillement a toutes les lignes.

    1) chaque ligne est validee (motif_rejet) ;
    2) parmi les bulletins valides, seul le DERNIER de chaque electeur est retenu ;
    3) tout le reste est publie dans la liste des exclusions avec son motif.
    """
    exclusions, dernier = [], {}
    valides = []
    for num, ligne in enumerate(lignes):
        motif = motif_rejet(ligne, num, election, dom, registre_valide)
        electeur = ligne.get("electeur") if isinstance(ligne, dict) else None
        if not isinstance(electeur, str):
            electeur = None
        if motif is None:
            valides.append(num)
            dernier[electeur] = num
        else:
            exclusions.append({"num": num, "electeur": electeur, "motif": motif})
    for num in valides:
        electeur = lignes[num]["electeur"]
        if dernier[electeur] != num:
            exclusions.append({"num": num, "electeur": electeur,
                               "motif": "remplace par le bulletin %d (seul le dernier compte)" % dernier[electeur]})
    exclusions.sort(key=lambda e: e["num"])
    retenus = sorted(dernier.values())
    return retenus, exclusions


def produit_homomorphe(lignes, retenus, election, dom):
    """(A_j, B_j) = produit des chiffres du choix j sur les bulletins retenus."""
    A, B = [], []
    for j in range(len(election["choix"])):
        A_j, B_j = elgamal_produit(((lignes[n]["a"][j], lignes[n]["b"][j]) for n in retenus), dom)
        A.append(A_j)
        B.append(B_j)
    return A, B


# =============================================================================
# PHASE 4 -- Depouillement
# =============================================================================

def dechiffrement_partiel(dom, scrutateur, A, drbg):
    """Travail d'UN scrutateur : d_j = A_j^{x_i} pour chaque choix + preuve de Chaum-Pedersen."""
    d, preuves = [], []
    for A_j in A:
        d_j, preuve = cp_prouver(dom, scrutateur["x"], scrutateur["h"], A_j, drbg)
        d.append(d_j)
        preuves.append(preuve)
    return {"scrutateur": scrutateur["indice"], "d": d, "preuves": preuves}


def combiner(dom, B, partiels, borne):
    """g^{T_j} = B_j / prod_i d_ij, puis T_j par baby-step/giant-step borne par N."""
    T = []
    for j, B_j in enumerate(B):
        produit_d = 1
        for partiel in partiels:
            produit_d = (produit_d * partiel["d"][j]) % dom.p
        c_j = (B_j * inverse_mod(produit_d, dom.p)) % dom.p
        T.append(bsgs(dom.g, c_j, dom.p, borne))
    return T


def tally(dossier, journal=print):
    """Commande `tally` : depouille le bordereau et publie resultat.json signe (PV)."""
    chrono = Chrono()
    election, dom = charger_election(chemin(dossier, "election"))
    registre = lire_json(chemin(dossier, "registre"), "registre.json")
    registre_valide, problemes = valider_registre(election, dom, registre)
    for p in problemes:
        journal("  [registre] " + p)
    lignes_texte = lire_lignes_board(chemin(dossier, "board"))
    objets, h_final = chrono.mesurer("verification de la chaine", verifier_chaine, lignes_texte, election["id"])
    retenus, exclusions = chrono.mesurer("validation des bulletins", analyser_bordereau,
                                         objets, election, dom, registre_valide)
    A, B = chrono.mesurer("produit homomorphe", produit_homomorphe, objets, retenus, election, dom)
    drbg = DRBGGS(bits_module=MODES[election["mode"]]["bits_drbg"])
    partiels = []
    for i in range(1, len(election["h_scrutateurs"]) + 1):
        scrutateur = lire_json(chemin_scrutateur(dossier, i), "secrets/scrutateur_%d.json" % i)
        exiger_champs(scrutateur, ["election", "indice", "x", "h"], "scrutateur %d" % i)
        if scrutateur["election"] != election["id"] or scrutateur["h"] != election["h_scrutateurs"][i - 1]:
            raise ErreurVeriVote("la cle du scrutateur %d ne correspond pas a l'election" % i)
        partiels.append(chrono.mesurer("dechiffrements partiels + preuves", dechiffrement_partiel,
                                       dom, scrutateur, A, drbg))
    try:
        T = chrono.mesurer("BSGS", combiner, dom, B, partiels, len(retenus))
    except ErreurGS as e:
        raise ErreurVeriVote("depouillement impossible : %s" % e)
    resultat = {
        "election": election["id"],
        "choix": election["choix"],
        "A": A, "B": B, "T": T,
        "nb_lignes": len(objets),
        "nb_retenus": len(retenus),
        "retenus": retenus,
        "exclusions": exclusions,
        "h_board": h_final.hex(),
        "partiels": partiels,
    }
    autorite = lire_json(chemin(dossier, "autorite"), "secrets/autorite.json")
    signer_objet(dom, autorite["x"], resultat, "sig")
    ecrire_json(chemin(dossier, "resultat"), resultat)
    journal("Depouillement : %d lignes, %d bulletins retenus, %d exclusions"
            % (len(objets), len(retenus), len(exclusions)))
    for nom, t in zip(election["choix"], T):
        journal("  %-12s %d voix" % (nom, t))
    return resultat, chrono.mesures


# =============================================================================
# PHASE 5 -- Archivage
# =============================================================================

def contenu_archive(texte_board, texte_resultat):
    return canon({"board.jsonl": texte_board, "resultat.json": texte_resultat})


def cle_mac_archive(K):
    """Cle HMAC derivee de la cle de session (separation des cles chiffrement / integrite)."""
    return kdf_gs(K + b"GS15-archive-MAC", 16)


def archive(dossier, journal=print):
    """Commande `archive` : archive.bin = nonce_8 || AES-GS-CTR_K(contenu) || HMAC-GS(16).

    La cle K (16 octets) sort du DRBG ; elle est enveloppee par Rabin-GS pour le detenteur
    de la cle d'archive ; archivage.json decrit le tout et est signe par l'autorite.
    """
    election, dom = charger_election(chemin(dossier, "election"))
    octets_board = lire_octets(chemin(dossier, "board"), "board.jsonl")
    octets_resultat = lire_octets(chemin(dossier, "resultat"), "resultat.json")
    try:
        clair = contenu_archive(octets_board.decode("utf-8"), octets_resultat.decode("utf-8"))
    except UnicodeDecodeError:
        raise ErreurVeriVote("archive : fichiers sources non UTF-8")
    drbg = DRBGGS(bits_module=MODES[election["mode"]]["bits_drbg"])
    debut = time.perf_counter()
    K = drbg.octets(16)
    nonce = drbg.octets(8)
    chiffre = aes_gs_ctr(K, nonce, clair)
    tag = hmac_gs(cle_mac_archive(K), nonce + chiffre)
    donnees = nonce + chiffre + tag
    enveloppe = rabin_envelopper(K, election["n_archive"])
    duree = time.perf_counter() - debut
    ecrire_octets(chemin(dossier, "archive"), donnees)
    archivage = {
        "election": election["id"],
        "format": "nonce(8) || AES-GS-128-CTR(contenu) || HMAC-GS(16)",
        "empreinte_archive": hash_gs(donnees).hex(),
        "taille": len(donnees),
        "enveloppe_rabin": enveloppe,
        "empreinte_board": hash_gs(octets_board).hex(),
        "empreinte_resultat": hash_gs(octets_resultat).hex(),
    }
    autorite = lire_json(chemin(dossier, "autorite"), "secrets/autorite.json")
    signer_objet(dom, autorite["x"], archivage, "sig")
    ecrire_json(chemin(dossier, "archivage"), archivage)
    journal("Archive de %d octets chiffree en %.3f s ; cle enveloppee par Rabin-GS" % (len(donnees), duree))
    return archivage


def ouvrir_archive(donnees, archivage, cle_rabin):
    """Detenteur de la cle d'archive : desenveloppe K, verifie le HMAC, dechiffre."""
    if len(donnees) < 8 + 16:
        raise ErreurVeriVote("archive.bin tronquee")
    try:
        K = rabin_ouvrir(archivage["enveloppe_rabin"], cle_rabin["p"], cle_rabin["q"])
    except (ErreurGS, KeyError, TypeError) as e:
        raise ErreurVeriVote("enveloppe Rabin : %s" % e)
    nonce, chiffre, tag = donnees[:8], donnees[8:-16], donnees[-16:]
    if not egalite_temps_constant(hmac_gs(cle_mac_archive(K), nonce + chiffre), tag):
        raise ErreurVeriVote("HMAC de l'archive invalide (archive alteree)")
    clair = aes_gs_ctr(K, nonce, chiffre)
    try:
        contenu = json.loads(clair.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ErreurVeriVote("contenu dechiffre illisible")
    return contenu
