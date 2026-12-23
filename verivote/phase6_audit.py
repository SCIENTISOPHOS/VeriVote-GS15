"""
PHASE 6 - L'audit (commande audit, ou gsaudit.py).

N'importe quel observateur peut le lancer : il relit les fichiers publics, refait tous
les calculs et donne un verdict contrôle par contrôle : OK, ÉCHEC (avec la cause) ou
NON ÉVALUÉ. Aucun secret n'est nécessaire, sauf la clé d'archive si l'on veut aussi
vérifier que l'archive se déchiffre correctement.
"""

import os

from libgs15 import (
    ErreurGS, cp_verifier, defaut_domaine, est_dans_groupe, hash_gs, puissance,
)
from verivote.formats import (
    ErreurVeriVote, est_liste_entiers, exiger, exiger_champs, lire_json, lire_octets,
    signature_valide,
)
from verivote.phase1_creation import MODES, charger_registre, lire_election
from verivote.phase3_bordereau import lire_lignes, verifier_chaine
from verivote.phase4_depouillement import assembler_parts, multiplier_bulletins, trier_bulletins
from verivote.phase5_archivage import contenu_a_archiver, ouvrir_archive

# Ce qu'une donnée mal formée peut provoquer pendant un calcul
ERREURS_PREVUES = (ErreurVeriVote, ErreurGS, LookupError, TypeError, ValueError,
                   AttributeError, ArithmeticError)


class Rapport:
    """La liste des contrôles effectués. L'audit réussit s'il n'y a aucun ÉCHEC."""

    def __init__(self):
        self.controles = []                       # triplets (statut, nom du contrôle, détail)

    def noter(self, statut, nom, detail=""):
        self.controles.append((statut, nom, detail))

    def controler(self, nom, fonction, *arguments):
        """Exécute un contrôle. La fonction renvoie un détail (texte) ou lève une erreur.

        Renvoie True si le contrôle est OK.
        """
        try:
            self.noter("OK", nom, fonction(*arguments))
            return True
        except ERREURS_PREVUES as erreur:
            detail = str(erreur)
            if not isinstance(erreur, (ErreurVeriVote, ErreurGS)):
                detail = "données invalides (%s : %s)" % (type(erreur).__name__, erreur)
            self.noter("ÉCHEC", nom, detail)
            return False

    def nombre(self, statut):
        return sum(1 for controle in self.controles if controle[0] == statut)

    @property
    def succes(self):
        return self.nombre("ÉCHEC") == 0

    def texte(self):
        lignes = ["[%-10s] %s : %s" % controle for controle in self.controles]
        lignes.append("")
        lignes.append("VERDICT : %s (%d contrôles OK, %d échecs, %d non évalués)" % (
            "AUDIT RÉUSSI" if self.succes else "AUDIT EN ÉCHEC",
            self.nombre("OK"), self.nombre("ÉCHEC"), self.nombre("NON ÉVALUÉ")))
        return "\n".join(lignes)


class Audit:
    """Chaque méthode est un contrôle : elle renvoie une phrase si tout va bien, sinon elle
    lève une ErreurVeriVote (via exiger) dont le message est la cause de l'échec."""

    def __init__(self, chemins, chemin_cle_archive=None):
        self.chemins = chemins
        self.chemin_cle_archive = chemin_cle_archive
        self.rapport = Rapport()

    # ----- l'élection ----------------------------------------------------------

    def lecture_election(self):
        self.election, self.dom = lire_election(self.chemins.election)
        return "élection %s, %d choix" % (self.election["id"], len(self.election["choix"]))

    def signature_election(self):
        exiger(signature_valide(self.dom, self.election["y_autorite"], self.election, "sig_autorite"),
               "signature invalide : election.json a été modifié")
        return "signée par l'autorité"

    def parametres(self):
        defaut = defaut_domaine(self.dom)
        exiger(defaut is None, str(defaut))
        bits, attendu = self.dom.p.bit_length(), MODES[self.election["mode"]]["p"]
        exiger(bits == attendu, "p fait %d bits au lieu de %d" % (bits, attendu))
        return "p = 2q + 1 premier sûr de %d bits, g d'ordre q" % bits

    def cles_publiques(self):
        parts = self.election["h_scrutateurs"]
        for cle in parts + [self.election["h"], self.election["y_autorite"]]:
            exiger(est_dans_groupe(cle, self.dom), "une clé publique est hors du groupe")
        produit = 1
        for h_i in parts:
            produit = produit * h_i % self.dom.p
        exiger(produit == self.election["h"], "h n'est pas le produit des clés des scrutateurs")
        return "h est bien le produit des %d clés des scrutateurs" % len(parts)

    # ----- le registre et le bordereau -------------------------------------------

    def registre(self):
        cles, defauts = charger_registre(self.chemins.registre, self.election, self.dom)
        self.cles_electeurs = cles
        exiger(not defauts, " ; ".join(defauts[:5]))
        return "%d électeurs certifiés" % len(cles)

    def chaine(self):
        self.bulletins, self.h_final = verifier_chaine(lire_lignes(self.chemins.board),
                                                       self.election["id"])
        return "%d lignes, dernière empreinte %s" % (len(self.bulletins), self.h_final.hex())

    def tri_des_bulletins(self):
        self.retenus, self.exclusions = trier_bulletins(self.bulletins, self.election, self.dom,
                                                        self.cles_electeurs)
        return "%d retenus, %d exclus" % (len(self.retenus), len(self.exclusions))

    # ----- le procès-verbal --------------------------------------------------------

    def lecture_pv(self):
        pv = lire_json(self.chemins.resultat)
        exiger_champs(pv, {"election": str, "choix": list, "A": list, "B": list, "T": list,
                           "partiels": list, "nb_lignes": int, "nb_retenus": int, "retenus": list,
                           "exclusions": list, "h_board": str, "sig": list}, "resultat.json")
        nb = len(self.election["choix"])
        exiger(pv["election"] == self.election["id"] and pv["choix"] == self.election["choix"],
               "ce procès-verbal concerne une autre élection")
        for champ in ("A", "B", "T"):
            exiger(est_liste_entiers(pv[champ], nb), "%s : %d entiers attendus" % (champ, nb))
        for nombre in pv["A"] + pv["B"]:
            exiger(est_dans_groupe(nombre, self.dom), "A ou B est hors du groupe")
        self.pv = pv
        return "bien formé"

    def signature_pv(self):
        exiger(signature_valide(self.dom, self.election["y_autorite"], self.pv),
               "signature invalide : le procès-verbal a été modifié")
        return "signé par l'autorité"

    def pv_meme_bordereau(self):
        exiger(self.pv["nb_lignes"] == len(self.bulletins),
               "le bordereau publié a %d lignes, celui qui a été dépouillé en avait %d"
               % (len(self.bulletins), self.pv["nb_lignes"]))
        exiger(self.pv["h_board"] == self.h_final.hex(),
               "dernière empreinte différente : ce n'est pas le bordereau qui a été dépouillé")
        return "le bordereau publié est celui qui a été dépouillé"

    def pv_memes_bulletins(self):
        nouvelles = ["ligne %d (%s) : %s" % (exclusion["num"], exclusion["electeur"], exclusion["motif"])
                     for exclusion in self.exclusions if exclusion not in self.pv["exclusions"]]
        exiger(not nouvelles, "exclusions absentes du PV : " + " ; ".join(nouvelles[:5]))
        exiger(self.pv["retenus"] == self.retenus and self.pv["exclusions"] == self.exclusions
               and self.pv["nb_retenus"] == len(self.retenus),
               "les bulletins retenus ou exclus ne sont pas ceux que l'on recalcule")
        return "mêmes bulletins retenus et mêmes exclusions"

    def pv_produit(self):
        A, B = multiplier_bulletins(self.bulletins, self.retenus, self.election, self.dom)
        exiger(A == self.pv["A"] and B == self.pv["B"],
               "(A, B) n'est pas le produit des bulletins retenus")
        return "(A, B) est le produit des bulletins retenus"

    def pv_preuves(self):
        parts, nb = self.pv["partiels"], len(self.election["choix"])
        exiger(len(parts) == len(self.election["h_scrutateurs"]), "il manque des scrutateurs")
        for i, (part, h_i) in enumerate(zip(parts, self.election["h_scrutateurs"]), start=1):
            exiger(part["scrutateur"] == i and est_liste_entiers(part["d"], nb)
                   and len(part["preuves"]) == nb, "scrutateur %d : part mal formée" % i)
            for j in range(nb):
                exiger(cp_verifier(self.dom, h_i, self.pv["A"][j], part["d"][j], part["preuves"][j]),
                       "scrutateur %d, choix %s : la preuve de déchiffrement est fausse"
                       % (i, self.election["choix"][j]))
        return "%d preuves de Chaum-Pedersen valides" % (len(parts) * nb)

    def pv_totaux(self):
        choix, T = self.election["choix"], self.pv["T"]
        for j, g_T in enumerate(assembler_parts(self.dom, self.pv["B"], self.pv["partiels"])):
            exiger(0 <= T[j] <= self.pv["nb_retenus"] and puissance(self.dom.g, T[j], self.dom.p) == g_T,
                   "le total publié pour %s est faux" % choix[j])
        return ", ".join("%s = %d" % couple for couple in zip(choix, T))

    def pv_somme(self):
        somme, nb = sum(self.pv["T"]), self.pv["nb_retenus"]
        exiger(somme == nb, "%d voix pour %d bulletins : un bulletin ne contient pas "
               "un seul 1 et des 0" % (somme, nb))
        return "%d voix pour %d bulletins" % (somme, nb)

    # ----- l'archive -----------------------------------------------------------------

    def signature_archivage(self):
        archivage = lire_json(self.chemins.archivage)
        exiger_champs(archivage, {"election": str, "taille": int, "enveloppe_rabin": int,
                                  "empreinte_archive": str, "empreinte_board": str,
                                  "empreinte_resultat": str, "sig": list}, "archivage.json")
        exiger(archivage["election"] == self.election["id"], "archive d'une autre élection")
        exiger(signature_valide(self.dom, self.election["y_autorite"], archivage),
               "signature invalide : archivage.json a été modifié")
        self.archivage = archivage
        return "signé par l'autorité"

    def empreinte_archive(self):
        donnees = lire_octets(self.chemins.archive)
        exiger(len(donnees) == self.archivage["taille"]
               and hash_gs(donnees).hex() == self.archivage["empreinte_archive"],
               "archive.bin a été modifié ou tronqué")
        return "%d octets, empreinte conforme" % len(donnees)

    def archive_a_jour(self):
        for chemin, champ in ((self.chemins.board, "empreinte_board"),
                              (self.chemins.resultat, "empreinte_resultat")):
            exiger(hash_gs(lire_octets(chemin)).hex() == self.archivage[champ],
                   "%s a changé depuis l'archivage" % os.path.basename(chemin))
        return "le bordereau et le PV n'ont pas changé depuis l'archivage"

    def dechiffrement_archive(self):
        clair = ouvrir_archive(lire_octets(self.chemins.archive), self.archivage,
                               lire_json(self.chemin_cle_archive))
        exiger(clair == contenu_a_archiver(self.chemins),
               "le contenu déchiffré n'est pas le bordereau et le PV publiés")
        return "enveloppe Rabin ouverte, HMAC correct, contenu identique"

    # ----- l'enchaînement des contrôles --------------------------------------------------

    def executer(self):
        """Un contrôle n'est lancé que si ceux dont il dépend ont réussi."""
        controler, noter = self.rapport.controler, self.rapport.noter

        if not controler("Lecture d'election.json", self.lecture_election):
            noter("NON ÉVALUÉ", "Autres contrôles", "impossibles sans election.json")
            return self.rapport
        controler("Signature d'election.json", self.signature_election)
        controler("Paramètres p, q, g", self.parametres)
        controler("Clés publiques", self.cles_publiques)

        self.cles_electeurs = None
        controler("Registre des électeurs", self.registre)
        chaine_ok = controler("Chaîne de hachage du bordereau", self.chaine)
        tri_ok = chaine_ok and self.cles_electeurs is not None
        if tri_ok:
            tri_ok = controler("Vérification de chaque bulletin", self.tri_des_bulletins)
        else:
            noter("NON ÉVALUÉ", "Vérification de chaque bulletin", "registre ou bordereau inutilisable")

        if controler("Lecture du procès-verbal", self.lecture_pv):
            controler("Signature du procès-verbal", self.signature_pv)
            if chaine_ok:
                controler("PV : même bordereau", self.pv_meme_bordereau)
            if tri_ok:
                controler("PV : mêmes bulletins", self.pv_memes_bulletins)
                controler("PV : produit homomorphe", self.pv_produit)
            else:
                noter("NON ÉVALUÉ", "PV : bulletins et produit homomorphe", "bordereau inutilisable")
            if controler("PV : preuves des scrutateurs", self.pv_preuves):
                if controler("PV : totaux", self.pv_totaux):
                    controler("PV : somme des voix", self.pv_somme)

        if not os.path.exists(self.chemins.archivage):
            noter("NON ÉVALUÉ", "Archive", "archivage.json absent (commande archive non lancée)")
        elif controler("Signature d'archivage.json", self.signature_archivage):
            controler("Empreinte d'archive.bin", self.empreinte_archive)
            controler("Archive à jour", self.archive_a_jour)
            if self.chemin_cle_archive is None:
                noter("NON ÉVALUÉ", "Déchiffrement de l'archive", "clé d'archive non fournie (--cle-archive)")
            else:
                controler("Déchiffrement de l'archive", self.dechiffrement_archive)
        return self.rapport


def auditer(chemins, chemin_cle_archive=None):
    """Commande audit : lance tous les contrôles et renvoie le Rapport."""
    return Audit(chemins, chemin_cle_archive).executer()
