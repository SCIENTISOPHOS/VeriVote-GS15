"""La ligne de commande, les codes de retour et les interdictions du sujet."""

import ast
import contextlib
import glob
import io
import os
import tempfile
import unittest

from verivote.__main__ import main
from verivote.formats import ecrire_octets, lire_octets

INTERDITS = {"hashlib", "hmac", "secrets", "ssl", "Crypto", "Cryptodome", "cryptography"}


def lancer(*arguments):
    """Exécute une commande. Renvoie (code de retour, texte affiché)."""
    sortie = io.StringIO()
    with contextlib.redirect_stdout(sortie), contextlib.redirect_stderr(sortie):
        try:
            code = main(list(arguments))
        except SystemExit as fin:                               # erreur d'options (argparse)
            code = fin.code
    return code, sortie.getvalue()


class TestCommandes(unittest.TestCase):
    def setUp(self):
        temporaire = tempfile.TemporaryDirectory()
        self.addCleanup(temporaire.cleanup)
        self.d = temporaire.name

    def test_scenario_de_l_annexe_b(self):
        """setup, vote, tally, archive, audit avec les options écrites dans le sujet."""
        d = self.d
        ecrire_octets(d + "/electeurs.json", b'["E1", "E2"]')
        election = ("--election", d + "/election.json")
        board = ("--board", d + "/board.jsonl")
        self.assertEqual(lancer("setup", "--question", "Q ?", "--electeurs", d + "/electeurs.json",
                                "--dossier", d)[0], 0)
        self.assertEqual(lancer("keygen", "--nom", "E3", "--dossier", d)[0], 0)
        for nom, choix in (("E1", "OUI"), ("E2", "NON"), ("E3", "OUI")):
            code, texte = lancer("vote", *election, "--cles", "%s/cles/%s.json" % (d, nom), "--choix", choix)
            self.assertEqual(code, 0, texte)
            self.assertIn("Reçu", texte)
        code, texte = lancer("tally", *election, *board)
        self.assertEqual(code, 0, texte)
        self.assertRegex(texte, r"OUI +2 voix")
        self.assertEqual(lancer("archive", *election)[0], 0)
        fichiers = ("--resultat", d + "/resultat.json", "--archive", d + "/archive.bin")
        code, texte = lancer("audit", *election, *board, *fichiers,
                             "--cle-archive", d + "/secrets/archive_rabin.json")
        self.assertEqual(code, 0, texte)
        self.assertIn("AUDIT RÉUSSI", texte)
        self.assertEqual(lancer("ouvrir-archive", "--dossier", d, "--cle-archive",
                                d + "/secrets/archive_rabin.json", "--sortie", d + "/s")[0], 0)
        self.assertEqual(lire_octets(d + "/s/board.jsonl"), lire_octets(d + "/board.jsonl"))
        # une altération : code de retour 1
        contenu = lire_octets(d + "/board.jsonl").replace(b'"E1"', b'"E2"', 1)
        ecrire_octets(d + "/board.jsonl", contenu)
        code, texte = lancer("audit", "--dossier", d)
        self.assertEqual(code, 1)
        self.assertIn("chaîne rompue", texte)

    def test_erreurs(self):
        """Code 2 et message clair, jamais de pile d'appels Python."""
        for arguments in (["vote", "--dossier", self.d, "--cles", "absent.json", "--choix", "OUI"],
                          ["tally", "--dossier", self.d], ["archive", "--dossier", self.d],
                          ["simulate", "--dossier", self.d + "/s", "--electeurs", "0"],
                          ["simulate", "--dossier", self.d + "/s", "--erreur", "2"]):
            code, texte = lancer(*arguments)
            self.assertEqual(code, 2, texte)
            self.assertIn("ERREUR", texte)
        self.assertEqual(lancer("commande-inconnue")[0], 2)
        self.assertEqual(lancer("audit", "--dossier", self.d)[0], 1)

    def test_simulate(self):
        code, texte = lancer("simulate", "--electeurs", "20", "--erreur", "0.3", "--dossier", self.d + "/s")
        self.assertEqual(code, 0, texte)
        self.assertIn("CONFORME", texte)
        self.assertIn("bulletins/s", texte)


class TestInterdictions(unittest.TestCase):
    def test_imports(self):
        """Aucune bibliothèque interdite ; `random` seulement dans le bloc 1."""
        racine = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        fichiers = glob.glob(racine + "/*.py")
        for dossier in ("blocs", "verivote", "attaques"):
            fichiers += glob.glob("%s/%s/*.py" % (racine, dossier))
        self.assertGreater(len(fichiers), 20)
        for fichier in fichiers:
            for noeud in ast.walk(ast.parse(lire_octets(fichier))):
                noms = []
                if isinstance(noeud, ast.Import):
                    noms = [alias.name.split(".")[0] for alias in noeud.names]
                elif isinstance(noeud, ast.ImportFrom):
                    noms = [noeud.module.split(".")[0]]
                self.assertFalse(INTERDITS & set(noms), fichier)
                if "random" in noms:
                    self.assertTrue(fichier.endswith("bloc1_arithmetique.py"), fichier)


if __name__ == "__main__":
    unittest.main()
