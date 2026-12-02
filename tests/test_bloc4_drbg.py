"""Bloc 4 -- KDF-GS et DRBG-GS (BBS modifie, re-seed toutes les 2^16 sorties)."""

import unittest

import _chemin  # noqa: F401
import libgs15 as L

# Module de Blum fixe pour des tests reproductibles : 499 et 547 sont premiers et = 3 mod 4
N_PETIT = 499 * 547


class TestKDF(unittest.TestCase):
    def test_definition(self):
        graine = b"graine"
        attendu = L.hash_gs(graine + b"\x00\x00\x00\x00") + L.hash_gs(graine + b"\x00\x00\x00\x01")
        self.assertEqual(L.kdf_gs(graine, 32), attendu)
        self.assertEqual(L.kdf_gs(graine, 20), attendu[:20])
        self.assertEqual(L.kdf_gs(graine, 0), b"")

    def test_prefixe(self):
        self.assertEqual(L.kdf_gs(b"x", 50)[:17], L.kdf_gs(b"x", 17))


class TestDRBG(unittest.TestCase):
    def test_definition_bbs(self):
        drbg = L.DRBGGS(n=N_PETIT, nonce=b"nonce")
        s = L.octets_vers_entier(L.hash_gs(b"nonce")) % N_PETIT
        attendu = []
        for _ in range(10):
            s = s * s % N_PETIT
            attendu.append(s & 0xFF)
        self.assertEqual(list(drbg.octets(10)), attendu)

    def test_determinisme(self):
        a = L.DRBGGS(n=N_PETIT, nonce=b"meme graine")
        b = L.DRBGGS(n=N_PETIT, nonce=b"meme graine")
        c = L.DRBGGS(n=N_PETIT, nonce=b"autre graine")
        self.assertEqual(a.octets(32), b.octets(32))
        self.assertNotEqual(L.DRBGGS(n=N_PETIT, nonce=b"meme graine").octets(32), c.octets(32))

    def test_compteur_et_reseed(self):
        nonces = iter([bytes([i]) * 32 for i in range(10)])
        drbg = L.DRBGGS(n=N_PETIT, nonce=b"depart", source_entropie=lambda n: next(nonces))
        drbg.octets(L.PERIODE_RESEED)
        self.assertEqual(drbg.nb_sorties, L.PERIODE_RESEED)
        self.assertEqual(drbg.nb_reseed, 0)
        drbg.octet()                                   # 2^16 + 1 eme sortie : re-seed automatique
        self.assertEqual(drbg.nb_reseed, 1)
        self.assertEqual(drbg.etat_compteurs()["sorties_depuis_semence"], 1)

    def test_entier_aleatoire_bornes(self):
        drbg = L.DRBGGS(bits_module=128)
        valeurs = [drbg.entier_aleatoire(5, 9) for _ in range(300)]
        self.assertEqual(set(valeurs), {5, 6, 7, 8, 9})
        grand = drbg.entier_aleatoire(1, 2 ** 200)
        self.assertTrue(1 <= grand <= 2 ** 200)

    def test_module_blum(self):
        n, p, q = L.generer_module_blum(128)
        self.assertEqual(n, p * q)
        self.assertEqual((p % 4, q % 4), (3, 3))


if __name__ == "__main__":
    unittest.main()
