"""Bloc 4 : KDF-GS et DRBG-GS."""

import unittest

from libgs15 import (
    DRBG, PERIODE_GRAINE, ErreurGS, generer_blum, hash_gs, kdf_gs, miller_rabin, octets_vers_entier,
)


class TestKdf(unittest.TestCase):
    def test_definition(self):
        attendu = hash_gs(b"graine\0\0\0\0") + hash_gs(b"graine\0\0\0\1") + hash_gs(b"graine\0\0\0\2")
        self.assertEqual(kdf_gs(b"graine", 40), attendu[:40])
        self.assertEqual(kdf_gs(b"graine", 0), b"")


class TestDrbg(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.n, cls.p, cls.q = generer_blum(256)

    def test_module_de_blum(self):
        self.assertEqual((self.p * self.q, self.p % 4, self.q % 4), (self.n, 3, 3))
        self.assertTrue(miller_rabin(self.p) and miller_rabin(self.q))

    def test_definition(self):
        """s0 = H(nonce) mod n ; s <- s^2 mod n ; sortie = octet de poids faible."""
        s = octets_vers_entier(hash_gs(b"nonce")) % self.n
        attendu = []
        for _ in range(20):
            s = s * s % self.n
            attendu.append(s % 256)
        self.assertEqual(list(DRBG(self.n, b"nonce").octets(20)), attendu)
        self.assertEqual(list(DRBG(self.n, b"nonce", echauffement=5).octets(15)), attendu[5:])

    def test_graines_du_systeme_differentes(self):
        self.assertNotEqual(DRBG(self.n).octets(16), DRBG(self.n).octets(16))

    def test_compteur_et_nouvelle_graine(self):
        drbg = DRBG(self.n, b"nonce")
        drbg.octets(PERIODE_GRAINE)
        self.assertEqual((drbg.nb_sorties, drbg.nb_graines), (PERIODE_GRAINE, 1))
        drbg.octet()
        self.assertEqual((drbg.nb_sorties, drbg.nb_graines), (PERIODE_GRAINE + 1, 2))

    def test_entier(self):
        drbg = DRBG(self.n, b"nonce", echauffement=16)
        tirages = [drbg.entier(3, 12) for _ in range(5000)]
        self.assertEqual(set(tirages), set(range(3, 13)))
        for valeur in range(3, 13):                             # environ 500 fois chacune
            self.assertTrue(380 < tirages.count(valeur) < 620, tirages.count(valeur))
        self.assertEqual(drbg.entier(7, 7), 7)
        self.assertRaises(ErreurGS, drbg.entier, 5, 4)


if __name__ == "__main__":
    unittest.main()
