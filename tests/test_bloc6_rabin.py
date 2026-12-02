"""Bloc 6 -- Rabin-GS (Test 7 de la section 8)."""

import unittest

import _chemin  # noqa: F401
import libgs15 as L


class TestRabin(unittest.TestCase):
    def test_section8_test7(self):
        p, q, m = 7, 11, 20
        c = m * m % 77
        self.assertEqual(c, 15)
        self.assertEqual(pow(c, (p + 1) // 4, p), 1)      # m_p = 15^2 mod 7 = 1
        self.assertEqual(pow(c, (q + 1) // 4, q), 9)      # m_q = 15^3 mod 11 = 9
        self.assertEqual(L.bezout(7, 11), (1, -3, 2))     # 7*(-3) + 11*2 = 1
        racines = L.rabin_racines(c, p, q)
        self.assertEqual(sorted(racines), [13, 20, 57, 64])
        for r in racines:
            self.assertEqual(r * r % 77, 15)

    def test_enveloppe(self):
        n, p, q = L.rabin_generer_cles(256)
        cle = bytes(range(100, 116))
        c = L.rabin_envelopper(cle, n)
        self.assertEqual(L.rabin_ouvrir(c, p, q), cle)

    def test_enveloppe_invalide(self):
        n, p, q = L.rabin_generer_cles(256)
        with self.assertRaises(L.ErreurGS):
            L.rabin_ouvrir(4, p, q)                    # carre de 2 : pas de redondance 0xB7
        with self.assertRaises(L.ErreurGS):
            L.rabin_envelopper(b"trop court", n)
        with self.assertRaises(L.ErreurGS):
            L.rabin_ouvrir(n + 5, p, q)                # hors bornes


if __name__ == "__main__":
    unittest.main()
