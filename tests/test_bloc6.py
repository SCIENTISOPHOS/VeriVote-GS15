"""Bloc 6 : Rabin-GS."""

import os
import unittest

from libgs15 import ErreurGS, generer_blum, rabin_envelopper, rabin_ouvrir, rabin_racines


class TestRabin(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.n, cls.p, cls.q = generer_blum(256)

    def test_sujet(self):
        """Test 7 : p = 7, q = 11, m = 20."""
        c = 20 * 20 % 77
        self.assertEqual(c, 15)
        self.assertEqual(sorted(rabin_racines(c, 7, 11)), [13, 20, 57, 64])

    def test_aller_retour(self):
        for _ in range(20):
            cle = os.urandom(16)
            self.assertEqual(rabin_ouvrir(rabin_envelopper(cle, self.n), self.p, self.q), cle)

    def test_production(self):
        n, p, q = generer_blum(1024)
        cle = os.urandom(16)
        self.assertEqual(rabin_ouvrir(rabin_envelopper(cle, n), p, q), cle)

    def test_enveloppe_invalide(self):
        c = rabin_envelopper(os.urandom(16), self.n)
        self.assertRaises(ErreurGS, rabin_ouvrir, c + 1, self.p, self.q)
        self.assertRaises(ErreurGS, rabin_ouvrir, -1, self.p, self.q)
        self.assertRaises(ErreurGS, rabin_ouvrir, self.n, self.p, self.q)

    def test_entrees_invalides(self):
        self.assertRaises(ErreurGS, rabin_envelopper, b"court", self.n)
        self.assertRaises(ErreurGS, rabin_envelopper, bytes(16), 77)


if __name__ == "__main__":
    unittest.main()
