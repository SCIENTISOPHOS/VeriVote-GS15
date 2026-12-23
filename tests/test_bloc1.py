"""Bloc 1 : arithmétique. Lancer tous les tests :  python -m unittest discover tests"""

import random
import unittest

from blocs import bloc1_arithmetique as bloc1
from libgs15 import (
    ErreurGS, bezout, entier_vers_octets, generer_premier, generer_premier_sur, inverse_mod,
    miller_rabin, octets_vers_entier, pgcd, puissance_mod,
)


class TestConversions(unittest.TestCase):
    def test_valeurs(self):
        self.assertEqual(entier_vers_octets(258), b"\x01\x02")
        self.assertEqual(entier_vers_octets(258, 4), b"\x00\x00\x01\x02")
        self.assertEqual(entier_vers_octets(0), b"\x00")
        self.assertEqual(octets_vers_entier(b"\x01\x02"), 258)

    def test_aller_retour(self):
        for n in (0, 1, 255, 256, 2 ** 64 - 1, 2 ** 1024 + 12345):
            self.assertEqual(octets_vers_entier(entier_vers_octets(n)), n)

    def test_erreurs(self):
        self.assertRaises(ErreurGS, entier_vers_octets, -1)
        self.assertRaises(ErreurGS, entier_vers_octets, 256, 1)


class TestPgcdBezout(unittest.TestCase):
    def test_pgcd(self):
        self.assertEqual(pgcd(48, 18), 6)
        self.assertEqual(pgcd(17, 0), 17)

    def test_bezout(self):
        self.assertEqual(bezout(7, 11), (1, -3, 2))             # l'identité du Test 7
        for _ in range(200):
            a, b = random.getrandbits(128), random.getrandbits(128)
            g, u, v = bezout(a, b)
            self.assertEqual(g, pgcd(a, b))
            self.assertEqual(a * u + b * v, g)

    def test_inverse(self):
        self.assertEqual(inverse_mod(3, 11), 4)
        self.assertEqual(inverse_mod(-3, 11) * -3 % 11, 1)
        self.assertRaises(ErreurGS, inverse_mod, 6, 9)


class TestPuissance(unittest.TestCase):
    def test_sujet(self):
        self.assertEqual(puissance_mod(2, 55, 221), 128)        # Test 3 du sujet

    def test_identique_a_pow(self):
        """C'est ce test qui nous autorise à utiliser pow() ensuite."""
        for _ in range(200):
            a, e, n = (random.getrandbits(256) for _ in range(3))
            self.assertEqual(puissance_mod(a, e, n + 1), pow(a, e, n + 1))

    def test_cas_limites(self):
        self.assertEqual(puissance_mod(5, 0, 7), 1)
        self.assertEqual(puissance_mod(5, 3, 1), 0)
        self.assertEqual(puissance_mod(3, -1, 11), 4)
        self.assertRaises(ErreurGS, puissance_mod, 2, 3, 0)


class TestPremiers(unittest.TestCase):
    def test_sujet(self):
        """Test 3 : 221 = 13*17 est composé ; 2047 trompe la base 2 mais pas la base 3."""
        self.assertFalse(miller_rabin(221, [2]))
        self.assertTrue(miller_rabin(2047, [2]))
        self.assertFalse(miller_rabin(2047, [3]))

    def test_petits_nombres(self):
        trouves = [n for n in range(3000) if miller_rabin(n)]
        attendus = [n for n in range(2, 3000) if all(n % d for d in range(2, int(n ** 0.5) + 1))]
        self.assertEqual(trouves, attendus)

    def test_carmichael_et_grands(self):
        for n in (561, 41041, 825265, 321197185, 3215031751):
            self.assertFalse(miller_rabin(n))
        self.assertTrue(miller_rabin(2 ** 127 - 1))             # nombre de Mersenne premier
        self.assertFalse(miller_rabin((2 ** 127 - 1) * (2 ** 89 - 1)))

    def test_generation(self):
        for bits in (5, 8, 16, 64, 128):
            p, q = generer_premier_sur(bits)
            self.assertEqual((p, p.bit_length()), (2 * q + 1, bits))
            self.assertTrue(miller_rabin(p) and miller_rabin(q))
        self.assertEqual(generer_premier(64, congru_3_mod_4=True) % 4, 3)


class TestSansPow(unittest.TestCase):
    def test_notre_fonction_suffit(self):
        """Tout marche aussi avec notre exponentiation à la place de pow()."""
        bloc1.UTILISER_POW = False
        try:
            self.assertEqual(bloc1.puissance(2, 55, 221), 128)
            p, q = generer_premier_sur(64)
            self.assertTrue(miller_rabin(p) and miller_rabin(q))
        finally:
            bloc1.UTILISER_POW = True


if __name__ == "__main__":
    unittest.main()
