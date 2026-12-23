"""
PHASE 4 - Le dépouillement (commande tally).

1. On écarte les bulletins incorrects et, si un électeur a voté plusieurs fois, on ne
   garde que son dernier bulletin valable. Toutes les exclusions sont publiées.
2. On multiplie les bulletins retenus entre eux : on obtient le total, chiffré.
3. Chaque scrutateur déchiffre sa part de ce total et prouve qu'il l'a fait honnêtement.
4. On assemble les parts et on retrouve le nombre de voix par logarithme discret borné.
"""

from libgs15 import (
    ErreurGS, bsgs, cp_prouver, elgamal_produit, est_dans_groupe, inverse_mod,
)
from verivote.formats import (
    Chrono, ErreurVeriVote, ecrire_json, est_entier, est_liste_entiers, exiger,
    signature_valide, signer_json,
)
from verivote.phase1_creation import (
    charger_election, charger_registre, charger_secret, nouveau_drbg,
)
from verivote.phase3_bordereau import lire_lignes, verifier_chaine

CHAMPS_BULLETIN = {"a", "b", "electeur", "election", "h", "num", "sig"}


# ---------------------------------------------------------------------------
# 1. Le tri des bulletins (utilisé aussi par l'audit)
# ---------------------------------------------------------------------------

def motif_rejet(bulletin, num, election, dom, cles_publiques):
    """Renvoie None si le bulletin est valable, sinon la raison de son exclusion."""
    # La forme d'abord : après ces tests, tous les types sont sûrs
    if set(bulletin) != CHAMPS_BULLETIN:
        return "format invalide (champs)"
    nb_choix = len(election["choix"])
    if (not isinstance(bulletin["electeur"], str) or not est_entier(bulletin["num"])
            or not est_liste_entiers(bulletin["a"], nb_choix)
            or not est_liste_entiers(bulletin["b"], nb_choix)
            or not est_liste_entiers(bulletin["sig"], 2)):
        return "format invalide (types)"
    # Le sens ensuite
    if bulletin["election"] != election["id"]:
        return "bulletin d'une autre élection"
    if bulletin["num"] != num:
        return "numéro incohérent (bulletin recopié ou déplacé)"
    if bulletin["electeur"] not in cles_publiques:
        return "électeur non inscrit"
    if not all(est_dans_groupe(nombre, dom) for nombre in bulletin["a"] + bulletin["b"]):
        return "chiffré hors du groupe"
    if not signature_valide(dom, cles_publiques[bulletin["electeur"]], bulletin, ignorer=("h",)):
        return "signature invalide"
    return None


def trier_bulletins(bulletins, election, dom, cles_publiques):
    """Renvoie (numéros des bulletins retenus, liste des exclusions avec leur motif)."""
    exclusions, dernier = [], {}                  # dernier[electeur] = son dernier bulletin
    for num, bulletin in enumerate(bulletins):
        electeur = bulletin.get("electeur")
        if not isinstance(electeur, str):
            electeur = None                       # on ne republie pas une donnée piégée
        motif = motif_rejet(bulletin, num, election, dom, cles_publiques)
        if motif is not None:
            exclusions.append({"num": num, "electeur": electeur, "motif": motif})
            continue
        if electeur in dernier:                   # il avait déjà voté : on remplace
            exclusions.append({"num": dernier[electeur], "electeur": electeur,
                               "motif": "remplacé par le bulletin %d" % num})
        dernier[electeur] = num
    exclusions.sort(key=lambda exclusion: exclusion["num"])
    return sorted(dernier.values()), exclusions


# ---------------------------------------------------------------------------
# 2. Le produit homomorphe
# ---------------------------------------------------------------------------

def multiplier_bulletins(bulletins, retenus, election, dom):
    """Pour chaque choix j : (A_j, B_j) = produit des chiffrés du choix j."""
    A, B = [], []
    for j in range(len(election["choix"])):
        chiffres = [(bulletins[num]["a"][j], bulletins[num]["b"][j]) for num in retenus]
        A_j, B_j = elgamal_produit(dom, chiffres)
        A.append(A_j)
        B.append(B_j)
    return A, B


# ---------------------------------------------------------------------------
# 3 et 4. Le déchiffrement réparti entre les scrutateurs
# ---------------------------------------------------------------------------

def dechiffrer_part(dom, secret, A, drbg):
    """Travail d'UN scrutateur : d_j = A_j^x_i pour chaque choix, avec sa preuve."""
    part = {"scrutateur": secret["indice"], "d": [], "preuves": []}
    for A_j in A:
        d, preuve = cp_prouver(dom, secret["x"], secret["h"], A_j, drbg.entier(1, dom.q - 1))
        part["d"].append(d)
        part["preuves"].append(preuve)
    return part


def assembler_parts(dom, B, parts):
    """Pour chaque choix j : g^T_j = B_j / (d_1j * d_2j * ... )."""
    resultat = []
    for j, B_j in enumerate(B):
        masque = 1
        for part in parts:
            masque = masque * part["d"][j] % dom.p
        resultat.append(B_j * inverse_mod(masque, dom.p) % dom.p)
    return resultat


# ---------------------------------------------------------------------------
# Commande tally
# ---------------------------------------------------------------------------

def depouiller(chemins, afficher=print):
    """Commande tally : dépouille et publie resultat.json (le procès-verbal, signé)."""
    chrono = Chrono()
    election, dom = charger_election(chemins.election)
    autorite = charger_secret(chemins.autorite, election, {"x": int})
    with chrono.etape("vérification du registre"):
        cles_publiques, defauts = charger_registre(chemins.registre, election, dom)
    for defaut in defauts:
        afficher("Attention, registre : " + defaut)
    with chrono.etape("vérification de la chaîne"):
        bulletins, h_final = verifier_chaine(lire_lignes(chemins.board), election["id"])
    with chrono.etape("vérification des bulletins"):
        retenus, exclusions = trier_bulletins(bulletins, election, dom, cles_publiques)
    with chrono.etape("produit homomorphe"):
        A, B = multiplier_bulletins(bulletins, retenus, election, dom)

    drbg = nouveau_drbg(election["mode"])
    parts = []
    for i, h_i in enumerate(election["h_scrutateurs"], start=1):
        secret = charger_secret(chemins.scrutateur(i), election, {"indice": int, "x": int, "h": int})
        exiger(secret["h"] == h_i, "la clé du scrutateur %d n'est pas celle de l'élection" % i)
        with chrono.etape("déchiffrement et preuves"):
            parts.append(dechiffrer_part(dom, secret, A, drbg))

    with chrono.etape("logarithme discret (BSGS)"):
        try:
            T = [bsgs(dom, g_T, len(retenus)) for g_T in assembler_parts(dom, B, parts)]
        except ErreurGS as erreur:
            raise ErreurVeriVote("dépouillement impossible : %s" % erreur)

    resultat = {
        "election": election["id"], "choix": election["choix"],
        "A": A, "B": B, "T": T, "partiels": parts,
        "nb_lignes": len(bulletins), "nb_retenus": len(retenus),
        "retenus": retenus, "exclusions": exclusions, "h_board": h_final.hex(),
    }
    ecrire_json(chemins.resultat, signer_json(dom, autorite["x"], resultat))
    afficher("%d lignes lues, %d bulletins retenus, %d exclus"
             % (len(bulletins), len(retenus), len(exclusions)))
    for choix, total in zip(election["choix"], T):
        afficher("  %-20s %d voix" % (choix, total))
    return resultat, chrono
