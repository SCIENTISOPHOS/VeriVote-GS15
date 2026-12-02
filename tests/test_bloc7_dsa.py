"""Bloc 7 -- DSA-GS a nonce deterministe (Test 6 de la section 8 et attaque L1 a la main)."""

import unittest

import _chemin  # noqa: F401
import libgs15 as L

DOM_JOUET = L.Domaine(23, 11, 2)


class TestSection8(unittest.TestCase):
    def test_section8_test6(self):
        x, y = 3, 8
        sig1 = L.dsa_signer_avec_k(DOM_JOUET, x, 7, 5)
        self.assertEqual(sig1, (9, 9))         # r = (2^5 mod 23) mod 11 = 9 ; s = 5^-1 (7 + 27) = 9
        self.assertTrue(L.dsa_verifier_e(DOM_JOUET, y, 7, sig1))
        sig2 = L.dsa_signer_avec_k(DOM_JOUET, x, 8, 5)
        self.assertEqual(sig2, (9, 7))
        self.assertTrue(L.dsa_verifier_e(DOM_JOUET, y, 8, sig2))
        # Attaque L1 : meme r => meme k.  k = (e - e') / (s - s'),  x = (s k - e) / r   (mod q)
        q = DOM_JOUET.q
        (r, s), (_, s2) = sig1, sig2
        k = (7 - 8) * L.inverse_mod(s - s2, q) % q
        self.assertEqual(k, 5)
        x_trouve = (s * k - 7) * L.inverse_mod(r, q) % q
        self.assertEqual(x_trouve, 3)
        self.assertEqual(pow(2, x_trouve, 23), y)


class TestDSA(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.drbg = L.DRBGGS(bits_module=128)
        cls.dom = L.generer_domaine(128, cls.drbg)
        cls.x, cls.y = L.dsa_generer_cles(cls.dom, cls.drbg)

    def test_signature_valide(self):
        sig = L.dsa_signer(self.dom, self.x, b"bulletin")
        self.assertTrue(L.dsa_verifier(self.dom, self.y, b"bulletin", sig))
        self.assertFalse(L.dsa_verifier(self.dom, self.y, b"bulletim", sig))
        self.assertFalse(L.dsa_verifier(self.dom, self.y, b"bulletin", (sig[0], sig[1] + 1)))

    def test_deterministe(self):
        """Meme message + meme cle => signature identique ; messages differents => r differents."""
        self.assertEqual(L.dsa_signer(self.dom, self.x, b"m1"), L.dsa_signer(self.dom, self.x, b"m1"))
        self.assertNotEqual(L.dsa_signer(self.dom, self.x, b"m1")[0], L.dsa_signer(self.dom, self.x, b"m2")[0])

    def test_nonce_dans_intervalle(self):
        for c in range(5):
            k = L.dsa_nonce(self.dom, self.x, b"m", c)
            self.assertTrue(1 <= k <= self.dom.q - 1)

    def test_bornes_verification(self):
        for sig in [(0, 1), (1, 0), (self.dom.q, 1), (1, self.dom.q), "abc", None, (1,)]:
            self.assertFalse(L.dsa_verifier(self.dom, self.y, b"m", sig))


if __name__ == "__main__":
    unittest.main()
