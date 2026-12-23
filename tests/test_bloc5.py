"""Bloc 5 : ElGamal homomorphe, BSGS, preuve de Chaum-Pedersen."""

import unittest

from libgs15 import (
    DRBG, Domaine, ErreurGS, bsgs, cp_prouver, cp_verifier, defaut_domaine, elgamal_chiffrer,
    elgamal_dechiffrer, elgamal_produit, est_dans_groupe, generer_blum, generer_cles,
    generer_domaine, puissance,
)

PETIT = Domaine(p=23, q=11, g=2)                                # le domaine de la section 8


class TestALaMain(unittest.TestCase):
    """Tests 4 et 5 du sujet : x = 3, h = 8."""

    def test_elgamal(self):
        c1, c2 = elgamal_chiffrer(PETIT, 8, 1, 4), elgamal_chiffrer(PETIT, 8, 1, 5)
        self.assertEqual((c1, c2), ((16, 4), (9, 9)))
        A, B = elgamal_produit(PETIT, [c1, c2])
        self.assertEqual((A, B), (6, 13))
        g_T = elgamal_dechiffrer(PETIT, 3, A, B)
        self.assertEqual((g_T, bsgs(PETIT, g_T, 2)), (4, 2))    # 1 + 1 = 2

    def test_bsgs(self):
        self.assertEqual(bsgs(PETIT, 9, 10), 5)                 # 2^5 = 32 = 9 (mod 23)


class TestDomaine(unittest.TestCase):
    def test_defauts(self):
        self.assertIsNone(defaut_domaine(PETIT))
        self.assertIn("2q + 1", defaut_domaine(Domaine(23, 7, 2)))
        self.assertIn("q n'est pas premier", defaut_domaine(Domaine(19, 9, 4)))
        self.assertIn("p n'est pas premier", defaut_domaine(Domaine(15, 7, 4)))
        self.assertIn("g n'est pas", defaut_domaine(Domaine(23, 11, 5)))
        self.assertIn("g n'est pas", defaut_domaine(Domaine(23, 11, 1)))

    def test_groupe(self):
        groupe = [x for x in range(-2, 30) if est_dans_groupe(x, PETIT)]
        self.assertEqual(groupe, sorted({pow(2, i, 23) for i in range(11)}))


class TestGrandsNombres(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.drbg = DRBG(generer_blum(256)[0], echauffement=16)
        cls.dom = generer_domaine(128, cls.drbg)
        cls.x, cls.h = generer_cles(cls.dom, cls.drbg)

    def alea(self):
        return self.drbg.entier(1, self.dom.q - 1)

    def test_homomorphisme(self):
        votes = [self.drbg.entier(0, 1) for _ in range(60)]
        chiffres = [elgamal_chiffrer(self.dom, self.h, v, self.alea()) for v in votes]
        g_T = elgamal_dechiffrer(self.dom, self.x, *elgamal_produit(self.dom, chiffres))
        self.assertEqual(bsgs(self.dom, g_T, 60), sum(votes))

    def test_chiffrement_aleatoire(self):
        self.assertNotEqual(elgamal_chiffrer(self.dom, self.h, 1, self.alea()),
                            elgamal_chiffrer(self.dom, self.h, 1, self.alea()))

    def test_bsgs_bornes(self):
        for borne in (0, 1, 2, 15, 16, 17, 1000):
            for T in {0, borne // 2, borne}:
                self.assertEqual(bsgs(self.dom, puissance(self.dom.g, T, self.dom.p), borne), T)
            hors_borne = puissance(self.dom.g, borne + 1, self.dom.p)
            self.assertRaises(ErreurGS, bsgs, self.dom, hors_borne, borne)

    def test_chaum_pedersen(self):
        A = puissance(self.dom.g, self.alea(), self.dom.p)
        d, preuve = cp_prouver(self.dom, self.x, self.h, A, self.alea())
        self.assertEqual(d, puissance(A, self.x, self.dom.p))
        self.assertTrue(cp_verifier(self.dom, self.h, A, d, preuve))
        self.assertFalse(cp_verifier(self.dom, self.h, A, d * self.dom.g % self.dom.p, preuve))
        for champ in ("a1", "a2", "z"):
            fausse = dict(preuve, **{champ: preuve[champ] + 1})
            self.assertFalse(cp_verifier(self.dom, self.h, A, d, fausse))

    def test_chaum_pedersen_menteur(self):
        """Un scrutateur qui utilise un autre secret que le sien est démasqué."""
        A = puissance(self.dom.g, self.alea(), self.dom.p)
        d, preuve = cp_prouver(self.dom, self.x + 1, self.h, A, self.alea())
        self.assertFalse(cp_verifier(self.dom, self.h, A, d, preuve))


if __name__ == "__main__":
    unittest.main()
