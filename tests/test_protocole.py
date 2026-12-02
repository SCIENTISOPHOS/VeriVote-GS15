"""Protocole VeriVote-GS de bout en bout + robustesse face aux entrees malveillantes."""

import json
import os
import shutil
import tempfile
import unittest

import _chemin  # noqa: F401
from verivote import protocole as P
from verivote.__main__ import main as cli
from verivote.audit import auditer
from verivote.formats import canon, contenu_sans


def silence(*_args):
    pass


def charger(chemin):
    with open(chemin, encoding="utf-8") as f:
        return json.load(f)


def sauver(chemin, obj):
    with open(chemin, "w", encoding="utf-8") as f:
        json.dump(obj, f)


class TestProtocole(unittest.TestCase):
    def setUp(self):
        self.dossier = tempfile.mkdtemp(prefix="verivote_")
        self.election, self.dom, _ = P.setup("Question ?", ["A", "B", "C"], ["E1", "E2", "E3", "E4"],
                                             self.dossier, nb_scrutateurs=2, journal=silence)
        self.cle = lambda e: P.chemin_cle_electeur(self.dossier, e)
        for electeur, choix in (("E1", "A"), ("E2", "B"), ("E3", "B"), ("E4", "C"), ("E1", "C")):
            P.vote(self.dossier, self.cle(electeur), choix, journal=silence)

    def tearDown(self):
        shutil.rmtree(self.dossier, ignore_errors=True)

    def chemin(self, nom):
        return P.chemin(self.dossier, nom)

    def lignes(self):
        with open(self.chemin("board"), encoding="utf-8") as f:
            return f.read().splitlines()

    def ecrire_lignes(self, lignes):
        with open(self.chemin("board"), "w", encoding="utf-8") as f:
            f.write("\n".join(lignes) + "\n")

    def recalculer_chaine(self, lignes):
        """Ce que ferait un attaquant habile : recalculer toutes les empreintes apres modification."""
        h = P.h0(self.election["id"])
        sortie = []
        for texte in lignes:
            ligne = json.loads(texte)
            ligne["h"] = h.hex()
            h = P.empreinte_ligne(h, ligne)
            sortie.append(canon(ligne).decode())
        return sortie

    def depouiller_et_archiver(self):
        P.tally(self.dossier, journal=silence)
        P.archive(self.dossier, journal=silence)

    def controle(self, rapport, debut_intitule):
        return [c for c in rapport.controles if c[1].startswith(debut_intitule)]

    # ------------------------------------------------------------------ cas nominal
    def test_cycle_complet(self):
        resultat, _ = P.tally(self.dossier, journal=silence)
        self.assertEqual(resultat["T"], [0, 2, 2])            # E1 a revote C : A=0, B=2, C=2
        self.assertEqual(resultat["retenus"], [1, 2, 3, 4])
        self.assertEqual(resultat["exclusions"][0]["num"], 0)
        P.archive(self.dossier, journal=silence)
        rapport = auditer(self.dossier, chemin_cle_archive=self.chemin("archive_rabin"))
        self.assertTrue(rapport.succes, rapport.texte())

    def test_keygen_nouvel_electeur(self):
        P.keygen(self.dossier, "E5", journal=silence)
        P.vote(self.dossier, self.cle("E5"), "A", journal=silence)
        resultat, _ = P.tally(self.dossier, journal=silence)
        self.assertEqual(resultat["T"], [1, 2, 2])

    # ------------------------------------------------------------------ attaque 4 : alterations
    def test_ligne_modifiee_chaine_rompue(self):
        self.depouiller_et_archiver()
        lignes = self.lignes()
        lignes[2] = lignes[2].replace('"electeur":"E3"', '"electeur":"E2"')
        self.ecrire_lignes(lignes)
        rapport = auditer(self.dossier)
        self.assertFalse(rapport.succes)
        echec = self.controle(rapport, "chaine de hachage")[0]
        self.assertEqual(echec[0], "ECHEC")
        self.assertIn("ligne 3", echec[2])                     # la ligne SUIVANTE detecte la rupture

    def test_ligne_supprimee_recalculee(self):
        self.depouiller_et_archiver()
        lignes = self.lignes()
        del lignes[3]
        self.ecrire_lignes(self.recalculer_chaine(lignes))
        rapport = auditer(self.dossier)
        self.assertFalse(rapport.succes)
        self.assertEqual(self.controle(rapport, "chaine de hachage")[0][0], "OK")
        self.assertEqual(self.controle(rapport, "empreinte du bordereau signee")[0][0], "ECHEC")

    def test_reordonnancement(self):
        self.depouiller_et_archiver()
        lignes = self.lignes()
        lignes[1], lignes[2] = lignes[2], lignes[1]
        self.ecrire_lignes(self.recalculer_chaine(lignes))
        rapport = auditer(self.dossier)
        self.assertFalse(rapport.succes)
        self.assertEqual(self.controle(rapport, "liste des bulletins retenus")[0][0], "ECHEC")

    def test_pv_modifie(self):
        P.tally(self.dossier, journal=silence)
        resultat = charger(self.chemin("resultat"))
        resultat["T"] = [2, 1, 1]
        sauver(self.chemin("resultat"), resultat)
        rapport = auditer(self.dossier)
        self.assertEqual(self.controle(rapport, "signature de l'autorite sur le PV")[0][0], "ECHEC")
        self.assertEqual(self.controle(rapport, "resultat du choix")[0][0], "ECHEC")

    def test_archive_alteree(self):
        self.depouiller_et_archiver()
        with open(self.chemin("archive"), "r+b") as f:
            f.seek(20)
            octet = f.read(1)
            f.seek(20)
            f.write(bytes([octet[0] ^ 1]))
        rapport = auditer(self.dossier, chemin_cle_archive=self.chemin("archive_rabin"))
        self.assertEqual(self.controle(rapport, "empreinte et taille de archive.bin")[0][0], "ECHEC")
        self.assertEqual(self.controle(rapport, "dechiffrement de l'archive")[0][0], "ECHEC")

    # ------------------------------------------------------------------ entrees malveillantes
    def test_json_invalide_sans_plantage(self):
        with open(self.chemin("election"), "w", encoding="utf-8") as f:
            f.write('{"id": "tronque", "p": 12')
        self.assertEqual(cli(["tally", "--dossier", self.dossier]), 2)
        rapport = auditer(self.dossier)
        self.assertFalse(rapport.succes)

    def test_entiers_hors_bornes(self):
        election = charger(self.chemin("election"))
        election["g"] = -5
        sauver(self.chemin("election"), election)
        self.assertEqual(cli(["vote", "--dossier", self.dossier, "--cles", self.cle("E1"), "--choix", "A"]), 2)

    def test_octets_tronques(self):
        with open(self.chemin("board"), "ab") as f:
            f.write(b'{"a": [1, 2\xff\xfe')
        self.assertEqual(cli(["tally", "--dossier", self.dossier]), 2)
        self.assertFalse(auditer(self.dossier).succes)

    def test_bulletin_hors_groupe_et_inconnu_exclus(self):
        bordereau = P.Bordereau(self.chemin("board"), self.election["id"])
        bulletin = json.loads(self.lignes()[0])
        faux = contenu_sans(bulletin, "h")
        faux["num"] = bordereau.nb_lignes
        faux["a"] = [self.dom.p - 1] + faux["a"][1:]
        bordereau.ajouter(faux)
        inconnu = dict(faux, electeur="X", num=bordereau.nb_lignes)
        bordereau.ajouter(inconnu)
        resultat, _ = P.tally(self.dossier, journal=silence)
        motifs = [e["motif"] for e in resultat["exclusions"]]
        self.assertTrue(any("hors du groupe" in m for m in motifs))
        self.assertTrue(any("non inscrit" in m for m in motifs))
        self.assertEqual(resultat["T"], [0, 2, 2])

    def test_choix_inconnu(self):
        self.assertEqual(cli(["vote", "--dossier", self.dossier, "--cles", self.cle("E1"), "--choix", "Z"]), 2)

    def test_fichier_absent(self):
        self.assertEqual(cli(["audit", "--dossier", os.path.join(self.dossier, "inexistant")]), 1)


if __name__ == "__main__":
    unittest.main()
