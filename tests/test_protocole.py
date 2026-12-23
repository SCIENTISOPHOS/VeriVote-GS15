"""Phases 1 à 5 : création, vote, bordereau, dépouillement, archivage."""

import os
import tempfile
import unittest

from blocs import bloc1_arithmetique as bloc1
from verivote.formats import Chemins, ErreurVeriVote, canon, ecrire_octets, lire_json, lire_octets
from verivote.phase1_creation import charger_election, charger_registre, creer_election, inscrire_electeur, nouveau_drbg
from verivote.phase2_vote import creer_bulletin, voter
from verivote.phase3_bordereau import Bordereau, lire_lignes, verifier_chaine
from verivote.phase4_depouillement import depouiller
from verivote.phase5_archivage import archiver, dechiffrer_authentifie, chiffrer_authentifie, extraire_archive
from verivote.phase6_audit import auditer
from verivote.simulation import INCIDENTS, abimer, fabriquer_parasite, simuler


def muet(*_):
    pass


class AvecElection(unittest.TestCase):
    """Crée une élection neuve pour chaque test."""

    choix = ["NON", "OUI"]
    electeurs = ["E1", "E2", "E3"]

    def setUp(self):
        temporaire = tempfile.TemporaryDirectory()
        self.addCleanup(temporaire.cleanup)
        self.dossier = temporaire.name
        self.chemins = Chemins(self.dossier)
        self.election, self.dom, _ = creer_election(self.chemins, "Question ?", self.choix,
                                                    self.electeurs, afficher=muet)

    def voter(self, nom, choix):
        return voter(self.chemins, self.chemins.electeur(nom), choix, muet)

    def depouiller(self):
        return depouiller(self.chemins, muet)[0]


class TestCreation(AvecElection):
    def test_fichiers(self):
        election, _ = charger_election(self.chemins.election)
        self.assertEqual(election["choix"], ["NON", "OUI"])
        cles, defauts = charger_registre(self.chemins.registre, election, self.dom)
        self.assertEqual((sorted(cles), defauts), (["E1", "E2", "E3"], []))

    def test_ne_pas_ecraser(self):
        with self.assertRaisesRegex(ErreurVeriVote, "existe déjà"):
            creer_election(self.chemins, "Q", ["A", "B"], ["E1"], afficher=muet)

    def test_parametres_refuses(self):
        for choix, electeurs in ((["OUI"], ["E1"]), (["A", "A"], ["E1"]), (["A", "B"], ["E1", "e1"]),
                                 (["A", "B"], ["../pirate"]), (["A", "B"], [""])):
            with self.assertRaises(ErreurVeriVote):
                creer_election(Chemins(self.dossier + "/x"), "Q", choix, electeurs, afficher=muet)

    def test_election_modifiee_refusee(self):
        texte = lire_octets(self.chemins.election).replace(b"Question ?", b"Question !")
        ecrire_octets(self.chemins.election, texte)
        with self.assertRaisesRegex(ErreurVeriVote, "signature"):
            self.voter("E1", "OUI")

    def test_inscription(self):
        inscrire_electeur(self.chemins, "E4", muet)
        self.voter("E4", "OUI")
        self.assertEqual(self.depouiller()["T"], [0, 1])
        with self.assertRaisesRegex(ErreurVeriVote, "déjà inscrit"):
            inscrire_electeur(self.chemins, "E4", muet)


class TestVoteEtDepouillement(AvecElection):
    def test_scenario_simple(self):
        self.voter("E1", "OUI")
        self.voter("E2", "NON")
        self.voter("E3", "OUI")
        self.assertEqual(self.depouiller()["T"], [1, 2])

    def test_seul_le_dernier_vote_compte(self):
        self.voter("E1", "OUI")
        self.voter("E1", "NON")
        resultat = self.depouiller()
        self.assertEqual((resultat["T"], resultat["retenus"]), ([1, 0], [1]))
        self.assertEqual(resultat["exclusions"][0]["motif"], "remplacé par le bulletin 1")

    def test_aucun_bulletin(self):
        self.assertEqual(self.depouiller()["T"], [0, 0])

    def test_choix_inconnu(self):
        with self.assertRaisesRegex(ErreurVeriVote, "choix inconnu"):
            self.voter("E1", "PEUT-ETRE")

    def test_chaque_incident_a_le_bon_motif(self):
        """On joue chaque incident du simulateur et on lit le motif d'exclusion publié."""
        motifs = {"signature_invalide": "signature invalide", "contenu_altere": "signature invalide",
                  "hors_groupe": "chiffré hors du groupe", "inconnu": "électeur non inscrit",
                  "rejeu": "numéro incohérent (bulletin recopié ou déplacé)",
                  "malforme": "format invalide (types)", "autre_election": "bulletin d'une autre élection"}
        self.assertEqual(set(motifs) | {"doublon"}, set(INCIDENTS))
        self.voter("E1", "OUI")                                 # ligne 0, valable
        bordereau = Bordereau(self.chemins.board, self.election["id"])
        ancien = {k: v for k, v in bulletins(self)[0].items() if k != "h"}
        cles, drbg = lire_json(self.chemins.electeur("E2")), nouveau_drbg("demo")
        for incident in motifs:
            num = bordereau.nb_lignes
            if incident in ("signature_invalide", "contenu_altere", "hors_groupe"):
                bulletin = creer_bulletin(self.election, self.dom, cles, 1, num, drbg)
                bordereau.ajouter(abimer(incident, bulletin, self.dom, cles))
            else:
                bordereau.ajouter(fabriquer_parasite(incident, self.election, self.dom, cles,
                                                     ancien, num, drbg))
        resultat = self.depouiller()
        self.assertEqual([e["motif"] for e in resultat["exclusions"]], list(motifs.values()))
        self.assertEqual(resultat["T"], [0, 1])
        self.assertTrue(auditer(self.chemins).succes)

    def test_bulletin_qui_chiffre_5(self):
        """Limite connue : on détecte le bulletin truqué par la somme, sans savoir lequel."""
        cles, drbg = lire_json(self.chemins.electeur("E1")), nouveau_drbg("demo")
        self.voter("E2", "NON")
        bulletin = creer_bulletin(self.election, self.dom, cles, 1, 1, drbg)
        bulletin["b"][1] = bulletin["b"][1] * self.dom.g % self.dom.p       # 1 + 1 = 2 voix
        from verivote.formats import signer_json
        Bordereau(self.chemins.board, self.election["id"]).ajouter(signer_json(self.dom, cles["x"], bulletin))
        self.assertEqual(self.depouiller()["T"], [1, 2])
        self.assertIn(("ÉCHEC", "PV : somme des voix"), [c[:2] for c in auditer(self.chemins).controles])


class TestTroisChoix(AvecElection):
    choix = ["ROUGE", "VERT", "BLEU"]

    def test_trois_choix(self):
        for nom, choix in (("E1", "BLEU"), ("E2", "ROUGE"), ("E3", "BLEU")):
            self.voter(nom, choix)
        self.assertEqual(self.depouiller()["T"], [1, 0, 2])
        self.assertTrue(auditer(self.chemins).succes)


def bulletins(test):
    return verifier_chaine(lire_lignes(test.chemins.board), test.election["id"])[0]


class TestBordereau(AvecElection):
    def test_ajout_seul_et_recu(self):
        self.voter("E1", "OUI")
        avant = lire_octets(self.chemins.board)
        _, recu, _ = self.voter("E2", "NON")
        apres = lire_octets(self.chemins.board)
        self.assertTrue(apres.startswith(avant))
        _, h = verifier_chaine(lire_lignes(self.chemins.board), self.election["id"])
        self.assertEqual(h.hex(), recu)

    def test_vote_refuse_si_chaine_rompue(self):
        self.voter("E1", "OUI")
        self.voter("E2", "OUI")
        lignes = lire_lignes(self.chemins.board)
        ecrire_octets(self.chemins.board, lignes[1] + b"\n")
        with self.assertRaisesRegex(ErreurVeriVote, "chaîne rompue à la ligne 0"):
            self.voter("E3", "OUI")

    def test_ligne_illisible(self):
        self.voter("E1", "OUI")
        ecrire_octets(self.chemins.board, lire_octets(self.chemins.board)[:50])
        with self.assertRaisesRegex(ErreurVeriVote, "ligne 0"):
            self.voter("E2", "OUI")

    def test_forme_canonique(self):
        self.assertEqual(canon({"b": 1, "a": [2, 3]}), b'{"a":[2,3],"b":1}')


class TestArchivage(AvecElection):
    def test_restitution(self):
        self.voter("E1", "OUI")
        self.depouiller()
        archiver(self.chemins, muet)
        sortie = self.dossier + "/sortie"
        extraire_archive(self.chemins, self.chemins.cle_archive, sortie, muet)
        for nom in ("board.jsonl", "resultat.json"):
            self.assertEqual(lire_octets(sortie + "/" + nom), lire_octets(self.dossier + "/" + nom))

    def test_chiffrement_authentifie(self):
        cle, nonce = os.urandom(16), os.urandom(8)
        donnees = chiffrer_authentifie(cle, nonce, b"bonjour")
        self.assertEqual(dechiffrer_authentifie(cle, donnees), b"bonjour")
        for i in range(len(donnees)):
            abime = bytearray(donnees)
            abime[i] ^= 1
            with self.assertRaises(ErreurVeriVote):
                dechiffrer_authentifie(cle, bytes(abime))


class TestSimulation(unittest.TestCase):
    def test_beaucoup_d_incidents(self):
        with tempfile.TemporaryDirectory() as dossier:
            succes, rapport, _ = simuler(Chemins(dossier + "/s"), 30, 0.7, graine="test", afficher=muet)
            self.assertTrue(succes, rapport.texte())
            # on peut relancer dans le même dossier, mais pas dans celui de quelqu'un d'autre
            self.assertTrue(simuler(Chemins(dossier + "/s"), 2, 0, afficher=muet)[0])
            with self.assertRaisesRegex(ErreurVeriVote, "contient déjà"):
                simuler(Chemins(dossier), 2, 0, afficher=muet)

    def test_scenario_rejouable(self):
        """Même graine : mêmes votes, mêmes incidents. Autre graine : autre scénario."""
        def jouer(graine):
            with tempfile.TemporaryDirectory() as dossier:
                chemins = Chemins(dossier)
                simuler(chemins, 20, 0.5, graine=graine, afficher=muet)
                pv = lire_json(chemins.resultat)
                return pv["T"], pv["exclusions"]
        self.assertEqual(jouer("soutenance"), jouer("soutenance"))
        self.assertNotEqual(jouer("soutenance"), jouer("autre"))

    def test_sans_pow(self):
        """Toute l'élection fonctionne avec NOTRE exponentiation."""
        bloc1.UTILISER_POW = False
        try:
            with tempfile.TemporaryDirectory() as dossier:
                self.assertTrue(simuler(Chemins(dossier), 5, 0.3, afficher=muet)[0])
        finally:
            bloc1.UTILISER_POW = True


if __name__ == "__main__":
    unittest.main()
