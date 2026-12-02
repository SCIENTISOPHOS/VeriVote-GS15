"""Bloc 5 -- ElGamal-GS homomorphe, BSGS, Chaum-Pedersen (Tests 4 et 5 de la section 8)."""

import unittest

import _chemin  # noqa: F401
import libgs15 as L

DOM_JOUET = L.Domaine(23, 11, 2)       # p = 23 = 2*11 + 1, g = 2 d'ordre 11


class TestSection8(unittest.TestCase):
    def test_section8_test4(self):
        x, h = 3, 8
        self.assertEqual(pow(2, x, 23), h)
        c1 = L.elgamal_chiffrer(DOM_JOUET, h, 1, r=4)
        c2 = L.elgamal_chiffrer(DOM_JOUET, h, 1, r=5)
        self.assertEqual(c1, (16, 4))      # (2^4, 2 * 8^4) = (16, 2*2) mod 23
        self.assertEqual(c2, (9, 9))       # (2^5, 2 * 8^5) = (9, 2*16) mod 23
        A, B = L.elgamal_produit([c1, c2], DOM_JOUET)
        self.assertEqual((A, B), (6, 13))  # (16*9, 4*9) mod 23
        self.assertEqual(L.elgamal_dechiffrer_exposant(DOM_JOUET, x, A, B), 4)   # = 2^2 -> T = 2
        self.assertEqual(L.bsgs(2, 4, 23, 2), 2)

    def test_section8_test5(self):
        """2^T = 9 (mod 23) avec une table de 4 elements (borne 15 -> m = ceil(sqrt(16)) = 4)."""
        self.assertEqual(L.bsgs(2, 9, 23, 15), 5)

    def test_bsgs_echec_propre(self):
        with self.assertRaises(L.ErreurGS):
            L.bsgs(2, 9, 23, 3)            # T = 5 > borne 3 : non atteignable
        with self.assertRaises(L.ErreurGS):
            L.bsgs(2, 5, 23, 10)           # 5 n'est pas une puissance de 2 (non carre)


class TestElGamal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.drbg = L.DRBGGS(bits_module=128)
        cls.dom = L.generer_domaine(96, cls.drbg)

    def test_domaine(self):
        ok, _ = L.verifier_domaine(self.dom)
        self.assertTrue(ok)
        self.assertFalse(L.verifier_domaine(L.Domaine(self.dom.p, self.dom.q, self.dom.p - 1))[0])

    def test_homomorphie(self):
        x, h = L.elgamal_generer_cles(self.dom, self.drbg)
        votes = [1, 0, 1, 1, 0, 1, 1, 0, 0, 1, 1]
        chiffres = [L.elgamal_chiffrer(self.dom, h, v, self.drbg) for v in votes]
        A, B = L.elgamal_produit(chiffres, self.dom)
        c = L.elgamal_dechiffrer_exposant(self.dom, x, A, B)
        self.assertEqual(L.bsgs(self.dom.g, c, self.dom.p, len(votes)), sum(votes))

    def test_semantiquement_sur(self):
        _, h = L.elgamal_generer_cles(self.dom, self.drbg)
        self.assertNotEqual(L.elgamal_chiffrer(self.dom, h, 1, self.drbg),
                            L.elgamal_chiffrer(self.dom, h, 1, self.drbg))

    def test_sous_groupe(self):
        self.assertTrue(L.est_dans_sous_groupe(self.dom.g, self.dom))
        self.assertFalse(L.est_dans_sous_groupe(self.dom.p - 1, self.dom))   # -1 non carre
        self.assertFalse(L.est_dans_sous_groupe(0, self.dom))
        self.assertFalse(L.est_dans_sous_groupe(self.dom.p + 4, self.dom))

    def test_chaum_pedersen(self):
        x, h = L.elgamal_generer_cles(self.dom, self.drbg)
        A = L.elgamal_chiffrer(self.dom, h, 1, self.drbg)[0]
        d, preuve = L.cp_prouver(self.dom, x, h, A, self.drbg)
        self.assertEqual(d, pow(A, x, self.dom.p))
        self.assertTrue(L.cp_verifier(self.dom, h, A, d, preuve))
        faux = d * self.dom.g % self.dom.p                      # dechiffrement partiel truque
        self.assertFalse(L.cp_verifier(self.dom, h, A, faux, preuve))
        preuve_alteree = dict(preuve, z=(preuve["z"] + 1) % self.dom.q)
        self.assertFalse(L.cp_verifier(self.dom, h, A, d, preuve_alteree))

    def test_cle_repartie(self):
        """Bonus : x = x1 + x2 + x3, h = h1 h2 h3 ; g^T = B / (A^x1 A^x2 A^x3)."""
        parts = [L.elgamal_generer_cles(self.dom, self.drbg) for _ in range(3)]
        h = 1
        for _, h_i in parts:
            h = h * h_i % self.dom.p
        A, B = L.elgamal_produit([L.elgamal_chiffrer(self.dom, h, v, self.drbg) for v in (1, 1, 0)], self.dom)
        produit = 1
        for x_i, _ in parts:
            produit = produit * pow(A, x_i, self.dom.p) % self.dom.p
        c = B * L.inverse_mod(produit, self.dom.p) % self.dom.p
        self.assertEqual(L.bsgs(self.dom.g, c, self.dom.p, 3), 2)


if __name__ == "__main__":
    unittest.main()
