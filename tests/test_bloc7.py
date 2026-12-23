"""Bloc 7 : DSA-GS."""

import unittest

from attaques.attaque1_nonce_dsa import retrouver_cle
from libgs15 import (
    DRBG, Domaine, dsa_nonce, dsa_signer, dsa_signer_avec_k, dsa_verifier, dsa_verifier_hache,
    generer_blum, generer_cles, generer_domaine,
)

PETIT = Domaine(p=23, q=11, g=2)


class TestALaMain(unittest.TestCase):
    """Test 6 du sujet : x = 3, y = 8, k = 5."""

    def test_signatures(self):
        self.assertEqual(dsa_signer_avec_k(PETIT, 3, 7, 5), (9, 9))
        self.assertEqual(dsa_signer_avec_k(PETIT, 3, 8, 5), (9, 7))
        self.assertTrue(dsa_verifier_hache(PETIT, 8, 7, 9, 9))
        self.assertTrue(dsa_verifier_hache(PETIT, 8, 8, 9, 7))
        self.assertFalse(dsa_verifier_hache(PETIT, 8, 8, 9, 9))

    def test_attaque(self):
        self.assertEqual(retrouver_cle(11, 7, (9, 9), 8, (9, 7)), (5, 3))


class TestDsa(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        drbg = DRBG(generer_blum(256)[0], echauffement=16)
        cls.dom = generer_domaine(128, drbg)
        cls.x, cls.y = generer_cles(cls.dom, drbg)
        cls.autre_y = generer_cles(cls.dom, drbg)[1]

    def test_signature(self):
        for message in (b"", b"bulletin", b"x" * 1000):
            r, s = dsa_signer(self.dom, self.x, message)
            self.assertTrue(dsa_verifier(self.dom, self.y, message, r, s))
            self.assertFalse(dsa_verifier(self.dom, self.y, message + b"!", r, s))
            self.assertFalse(dsa_verifier(self.dom, self.autre_y, message, r, s))
            self.assertFalse(dsa_verifier(self.dom, self.y, message, r, s + 1))

    def test_valeurs_interdites(self):
        r, s = dsa_signer(self.dom, self.x, b"m")
        for faux in ((0, s), (r, 0), (self.dom.q, s), (r + self.dom.q, s), (-1, s)):
            self.assertFalse(dsa_verifier(self.dom, self.y, b"m", *faux))

    def test_deterministe(self):
        self.assertEqual(dsa_signer(self.dom, self.x, b"m"), dsa_signer(self.dom, self.x, b"m"))
        nonces = {dsa_nonce(self.dom, self.x, b"m%d" % i, j) for i in range(20) for j in range(3)}
        self.assertEqual(len(nonces), 60)

    def test_petit_domaine_avec_rejets(self):
        """Avec q = 11, r ou s tombe souvent à 0 : le compteur doit régler le problème."""
        for i in range(200):
            message = b"%d" % i
            self.assertTrue(dsa_verifier(PETIT, 8, message, *dsa_signer(PETIT, 3, message)))


if __name__ == "__main__":
    unittest.main()
