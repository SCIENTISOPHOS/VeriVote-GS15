"""Les attaques et analyses donnent bien le résultat annoncé."""

import contextlib
import io
import tempfile
import unittest

from attaques import (
    analyse5_rabin, analyse6_drbg, attaque1_nonce_dsa, attaque2_anniversaires,
    attaque3_graine_faible, attaque4_bordereau, bonus_image,
)
from libgs15 import generer_blum, hash_gs


class TestAttaques(unittest.TestCase):
    def lancer(self, module, *arguments):
        with contextlib.redirect_stdout(io.StringIO()):
            return module.main(list(arguments))

    def test_attaque1(self):
        self.assertTrue(self.lancer(attaque1_nonce_dsa))

    def test_attaque2(self):
        m1, m2 = self.lancer(attaque2_anniversaires, "--bits", "16")
        self.assertNotEqual(m1, m2)
        self.assertEqual(hash_gs(m1)[:2], hash_gs(m2)[:2])

    def test_attaque3(self):
        self.assertTrue(self.lancer(attaque3_graine_faible, "--bits", "8"))

    def test_attaque4(self):
        self.assertTrue(self.lancer(attaque4_bordereau))

    def test_analyse5(self):
        self.assertTrue(self.lancer(analyse5_rabin))
        for n in (0, 1, 2, 3, 4, 15, 16, 17, 10 ** 40):
            r = analyse5_rabin.racine_entiere(n)
            self.assertTrue(r * r <= n < (r + 1) ** 2, n)

    def test_analyse6(self):
        n = generer_blum(1024)[0]
        self.assertLess(analyse6_drbg.mesurer(n, 0, 500)[1][0], 60)       # très biaisé
        self.assertGreater(analyse6_drbg.mesurer(n, 16, 500)[1][0], 180)  # normal

    def test_bonus_image(self):
        with tempfile.TemporaryDirectory() as dossier:
            versions = self.lancer(bonus_image, "--sortie", dossier)
        distincts = [bonus_image.blocs_distincts(d) for d in versions.values()]
        self.assertEqual(distincts[0], distincts[1])                      # ECB conserve les motifs
        self.assertEqual(distincts[2], bonus_image.COTE ** 2 // 16)       # CTR les efface


if __name__ == "__main__":
    unittest.main()
