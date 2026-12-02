"""Bloc 1 -- arithmetique de base (dont le Test 3 de la section 8 du sujet)."""

import random
import unittest

import _chemin  # noqa: F401
import libgs15 as L


class TestConversions(unittest.TestCase):
    def test_entier_octets_aller_retour(self):
        for n in (0, 1, 255, 256, 2 ** 64 - 1, 2 ** 1023 + 12345):
            self.assertEqual(L.octets_vers_entier(L.entier_vers_octets(n)), n)
        self.assertEqual(L.entier_vers_octets(1, 4), b"\x00\x00\x00\x01")
        self.assertEqual(L.entier_vers_octets(0x0102), b"\x01\x02")      # big-endian
        self.assertEqual(L.octets_vers_entier(b"\x01\x00"), 256)

    def test_entier_trop_grand(self):
        with self.assertRaises(L.ErreurGS):
            L.entier_vers_octets(256, 1)
        with self.assertRaises(L.ErreurGS):
            L.entier_vers_octets(-1)


class TestEuclide(unittest.TestCase):
    def test_pgcd(self):
        self.assertEqual(L.pgcd(240, 46), 2)
        self.assertEqual(L.pgcd(17, 5), 1)
        self.assertEqual(L.pgcd(0, 9), 9)

    def test_bezout(self):
        # Exemple du Test 7 : 7 * (-3) + 11 * 2 = 1
        self.assertEqual(L.bezout(7, 11), (1, -3, 2))
        for a, b in ((240, 46), (99, 78), (2 ** 61 - 1, 2 ** 31 - 1)):
            g, u, v = L.bezout(a, b)
            self.assertEqual(a * u + b * v, g)
            self.assertEqual(g, L.pgcd(a, b))

    def test_inverse_mod(self):
        self.assertEqual(L.inverse_mod(3, 11), 4)       # 3 * 4 = 12 = 1 mod 11
        self.assertEqual(L.inverse_mod(5, 11), 9)
        with self.assertRaises(L.ErreurGS):
            L.inverse_mod(6, 9)


class TestExponentiation(unittest.TestCase):
    def test_petits_cas(self):
        self.assertEqual(L.puissance_mod(2, 10, 1000), 24)
        self.assertEqual(L.puissance_mod(5, 0, 7), 1)
        self.assertEqual(L.puissance_mod(7, 1, 1), 0)
        self.assertEqual(L.puissance_mod(3, -1, 11), 4)

    def test_conforme_a_pow(self):
        """Condition du sujet pour utiliser pow() ensuite : notre algorithme est teste contre lui."""
        alea = random.Random(1)
        for _ in range(200):
            n = alea.getrandbits(256) | 1
            a, e = alea.getrandbits(256), alea.getrandbits(256)
            self.assertEqual(L.puissance_mod(a, e, n), pow(a, e, n))


class TestMillerRabin(unittest.TestCase):
    def test_section8_test3_221(self):
        """221 - 1 = 2^2 * 55 ; 2^55 mod 221 = 128 ; 128^2 mod 221 = 30 : jamais -1 -> compose."""
        self.assertEqual(L.puissance_mod(2, 55, 221), 128)
        self.assertEqual(128 * 128 % 221, 30)
        self.assertFalse(L.miller_rabin(221, [2]))

    def test_section8_test3_2047(self):
        """2047 = 23 * 89 est pseudo-premier fort en base 2 mais la base 3 le demasque."""
        self.assertEqual(2047, 23 * 89)
        self.assertTrue(L.miller_rabin(2047, [2]))
        self.assertFalse(L.miller_rabin(2047, [3]))
        self.assertFalse(L.miller_rabin(2047, [2, 3]))
        self.assertFalse(L.miller_rabin(2047))

    def test_premiers_et_composes(self):
        for p in (2, 3, 5, 97, 7919, 2 ** 61 - 1, 2 ** 127 - 1):
            self.assertTrue(L.miller_rabin(p), p)
        for n in (0, 1, 4, 561, 1105, 3215031751, (2 ** 61 - 1) * (2 ** 31 - 1)):
            self.assertFalse(L.miller_rabin(n), n)       # dont des nombres de Carmichael

    def test_premier_sur(self):
        for bits in (8, 16, 64, 128):
            p, q = L.generer_premier_sur(bits)
            self.assertEqual(p, 2 * q + 1)
            self.assertEqual(p.bit_length(), bits)
            self.assertTrue(L.miller_rabin(p) and L.miller_rabin(q))

    def test_premier_blum(self):
        p = L.generer_premier(64, congru_3_mod_4=True)
        self.assertEqual(p % 4, 3)
        self.assertEqual(p.bit_length(), 64)


class TestJacobi(unittest.TestCase):
    def test_contre_euler(self):
        p = 1019
        for a in range(1, 200):
            legendre = pow(a, (p - 1) // 2, p)
            self.assertEqual(L.jacobi(a, p), 1 if legendre == 1 else -1)
        self.assertEqual(L.jacobi(0, 7), 0)


if __name__ == "__main__":
    unittest.main()
