"""Robustesse : quelles que soient les données lues, l'audit ne plante jamais.

Ces tests lancent plusieurs centaines d'audits : ce sont les plus longs du projet.
"""

import json
import random
import unittest

from tests.test_audit import AvecElectionComplete
from verivote.formats import ecrire_octets, lire_octets


class TestRobustesse(AvecElectionComplete):
    def valeurs_absurdes(self, *noms):
        """Chaque champ de chaque fichier public reçoit des valeurs folles : jamais de plantage."""
        for nom in noms:
            chemin = getattr(self.chemins, nom)
            contenu = lire_octets(chemin)
            for champ in json.loads(contenu):
                for valeur in (None, True, -1, 0, 1e300, "x", "\ud800", [], [None], {}, 2 ** 5000):
                    self.falsifier(chemin, champ, valeur)
                    self.assertTrue(self.echecs(), "%s.%s = %r" % (nom, champ, valeur))
            ecrire_octets(chemin, contenu)

    def test_absurde_election(self):
        self.valeurs_absurdes("election", "registre")

    def test_absurde_resultat(self):
        self.valeurs_absurdes("resultat", "archivage")

    def test_octets_au_hasard(self):
        """On abîme un octet au hasard : l'audit échoue, ou la donnée lue est restée la même."""
        hasard = random.Random(15)
        for nom in ("election", "registre", "board", "resultat", "archivage"):
            chemin = getattr(self.chemins, nom)
            contenu = lire_octets(chemin)
            for _ in range(25):
                abime = bytearray(contenu)
                abime[hasard.randrange(len(abime))] = hasard.randrange(256)
                ecrire_octets(chemin, bytes(abime))
                if not self.echecs():
                    lire = (lambda t: [json.loads(l) for l in t.splitlines()]) if nom == "board" else json.loads
                    self.assertEqual(lire(bytes(abime)), lire(contenu), nom)
            ecrire_octets(chemin, contenu)


if __name__ == "__main__":
    unittest.main()
