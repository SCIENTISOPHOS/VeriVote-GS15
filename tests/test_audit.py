"""Phase 6 : l'audit doit repérer chaque falsification, et ne jamais planter."""

import json
import shutil
import tempfile
import unittest

from verivote.formats import Chemins, canon, ecrire_json, ecrire_octets, lire_json, lire_octets, signer_json
from verivote.phase1_creation import creer_election
from verivote.phase2_vote import voter
from verivote.phase4_depouillement import depouiller
from verivote.phase5_archivage import archiver
from verivote.phase6_audit import auditer


def muet(*_):
    pass


class AvecElectionComplete(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """Une seule élection complète ; chaque test travaille sur une copie."""
        cls.reference = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.reference)
        chemins = Chemins(cls.reference)
        cls.election, cls.dom, _ = creer_election(chemins, "Q ?", ["NON", "OUI"],
                                                  ["E1", "E2", "E3"], afficher=muet)
        for nom, choix in (("E1", "OUI"), ("E2", "NON"), ("E3", "OUI"), ("E1", "NON")):
            voter(chemins, chemins.electeur(nom), choix, muet)
        depouiller(chemins, muet)
        archiver(chemins, muet)

    def setUp(self):
        temporaire = tempfile.TemporaryDirectory()
        self.addCleanup(temporaire.cleanup)
        shutil.copytree(self.reference, temporaire.name, dirs_exist_ok=True)
        self.chemins = Chemins(temporaire.name)
        self.x_autorite = lire_json(self.chemins.autorite)["x"]

    def echecs(self):
        """{nom du contrôle: cause} pour tous les contrôles en échec."""
        rapport = auditer(self.chemins, self.chemins.cle_archive)
        return {nom: detail for statut, nom, detail in rapport.controles if statut == "ÉCHEC"}

    def falsifier(self, chemin, champ, valeur, resigner=None):
        """Change un champ ; `resigner` = nom du champ de signature si l'autorité triche aussi."""
        objet = lire_json(chemin)
        objet[champ] = valeur
        if resigner:
            signer_json(self.dom, self.x_autorite, objet, resigner)
        ecrire_json(chemin, objet)


class TestAudit(AvecElectionComplete):
    def test_election_intacte(self):
        rapport = auditer(self.chemins, self.chemins.cle_archive)
        self.assertTrue(rapport.succes, rapport.texte())
        self.assertEqual((rapport.nombre("OK"), rapport.nombre("NON ÉVALUÉ")), (19, 0))

    def test_sans_secret(self):
        """Un observateur sans aucune clé peut auditer ; seul le déchiffrement est non évalué."""
        shutil.rmtree(self.chemins.dossier + "/secrets")
        shutil.rmtree(self.chemins.dossier + "/cles")
        rapport = auditer(self.chemins)
        self.assertTrue(rapport.succes)
        self.assertEqual(rapport.nombre("NON ÉVALUÉ"), 1)

    # ----- élection et registre -------------------------------------------------

    def test_question_changee(self):
        self.falsifier(self.chemins.election, "question", "Autre ?")
        self.assertIn("Signature d'election.json", self.echecs())

    def test_g_faux_meme_signe(self):
        self.falsifier(self.chemins.election, "g", self.dom.p - 1, "sig_autorite")
        self.assertIn("Paramètres p, q, g", self.echecs())

    def test_h_faux_meme_signe(self):
        self.falsifier(self.chemins.election, "h", self.dom.g, "sig_autorite")
        self.assertIn("Clés publiques", self.echecs())

    def test_faux_electeur(self):
        registre = lire_json(self.chemins.registre)
        registre["electeurs"].append(dict(registre["electeurs"][0], electeur="FANTOME"))
        ecrire_json(self.chemins.registre, registre)
        self.assertIn("le certificat de FANTOME est invalide", self.echecs()["Registre des électeurs"])

    # ----- procès-verbal ----------------------------------------------------------

    def test_pv_modifie(self):
        self.falsifier(self.chemins.resultat, "T", [0, 3])
        echecs = self.echecs()
        self.assertIn("Signature du procès-verbal", echecs)
        self.assertIn("le total publié pour NON est faux", echecs["PV : totaux"])

    def test_autorite_malhonnete_totaux(self):
        """Même si l'autorité re-signe, les totaux faux sont repérés."""
        self.falsifier(self.chemins.resultat, "T", [0, 3], "sig")
        echecs = self.echecs()
        self.assertNotIn("Signature du procès-verbal", echecs)
        self.assertIn("PV : totaux", echecs)

    def test_autorite_malhonnete_exclusion(self):
        """L'autorité prétend avoir exclu un bulletin pourtant valable."""
        pv = lire_json(self.chemins.resultat)
        self.falsifier(self.chemins.resultat, "retenus", pv["retenus"][1:], "sig")
        self.assertIn("PV : mêmes bulletins", self.echecs())

    def test_scrutateur_malhonnete(self):
        pv = lire_json(self.chemins.resultat)
        pv["partiels"][1]["d"][0] = pv["partiels"][1]["d"][0] * self.dom.g % self.dom.p
        self.falsifier(self.chemins.resultat, "partiels", pv["partiels"], "sig")
        self.assertIn("scrutateur 2, choix NON", self.echecs()["PV : preuves des scrutateurs"])

    def test_produit_faux(self):
        pv = lire_json(self.chemins.resultat)
        self.falsifier(self.chemins.resultat, "B", [pv["B"][0] * self.dom.g % self.dom.p, pv["B"][1]], "sig")
        self.assertIn("PV : produit homomorphe", self.echecs())

    # ----- bordereau et archive -------------------------------------------------------

    def test_ligne_ajoutee_apres_coup(self):
        voter(self.chemins, self.chemins.electeur("E2"), "OUI", muet)
        echecs = self.echecs()
        self.assertIn("5 lignes", echecs["PV : même bordereau"])
        self.assertNotIn("Chaîne de hachage du bordereau", echecs)

    def test_derniere_ligne_modifiee(self):
        """Aucune ligne ne suit la dernière : c'est l'empreinte du PV qui protège."""
        lignes = lire_octets(self.chemins.board).splitlines()
        derniere = json.loads(lignes[-1])
        derniere["sig"][0] += 1
        ecrire_octets(self.chemins.board, b"\n".join(lignes[:-1] + [canon(derniere)]) + b"\n")
        echecs = self.echecs()
        self.assertIn("PV : même bordereau", echecs)
        self.assertIn("ligne 3 (E1) : signature invalide", echecs["PV : mêmes bulletins"])

    def test_archive_abimee(self):
        donnees = bytearray(lire_octets(self.chemins.archive))
        donnees[100] ^= 1
        ecrire_octets(self.chemins.archive, bytes(donnees))
        echecs = self.echecs()
        self.assertEqual(set(echecs), {"Empreinte d'archive.bin", "Déchiffrement de l'archive"})
        self.assertIn("HMAC", echecs["Déchiffrement de l'archive"])

    def test_archivage_modifie(self):
        self.falsifier(self.chemins.archivage, "taille", 1)
        self.assertIn("Signature d'archivage.json", self.echecs())

    def test_fichiers_absents(self):
        for nom in ("election", "registre", "board", "resultat", "archive"):
            chemin = getattr(self.chemins, nom)
            contenu = lire_octets(chemin)
            shutil.move(chemin, chemin + ".cache")
            self.assertTrue(any("introuvable" in cause for cause in self.echecs().values()), nom)
            ecrire_octets(chemin, contenu)


if __name__ == "__main__":
    unittest.main()
