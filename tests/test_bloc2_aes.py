"""Bloc 2 -- AES-GS-128 (Tests 1 et 2 de la section 8, KAT, CTR, bonus CBC)."""

import unittest

import _chemin  # noqa: F401
import libgs15 as L

# Vecteurs de controle (KAT) produits par notre implementation, a echanger entre binomes.
KAT_CLE = bytes(range(16))                                       # 000102...0f
KAT_CLAIR = bytes.fromhex("00112233445566778899aabbccddeeff")


class TestCorpsGF(unittest.TestCase):
    def test_section8_test1(self):
        self.assertEqual(L.gf_mult(2, 0x80), 0x1D)     # x * x^7 = x^8 = x^4+x^3+x^2+1
        self.assertEqual(L.gf_mult(3, 0x80), 0x9D)     # (x+1) x^7 = 0x1D xor 0x80
        self.assertEqual(L.gf_mult(2, 0x53), 0xA6)     # pas de reduction (0x53 < 0x80)
        self.assertEqual(L.gf_inverse(2), 0x8E)        # 2 * 0x8E = 0x11C xor 0x11D = 1
        self.assertEqual(L.gf_mult(2, 0x8E), 1)

    def test_inverses(self):
        for a in range(1, 256):
            self.assertEqual(L.gf_mult(a, L.gf_inverse(a)), 1)
        self.assertEqual(L.gf_inverse(0), 0)


class TestSBoxEtCadencement(unittest.TestCase):
    def test_section8_test2_sbox(self):
        self.assertEqual(L.AES_GS.SBOX[0], 0x5A)
        self.assertEqual(L.AES_GS.SBOX[1], 0x58)
        self.assertEqual(L.AES_GS.SBOX[2], 0x47)
        self.assertEqual(sorted(L.AES_GS.SBOX), list(range(256)))   # permutation

    def test_section8_test2_rcon(self):
        self.assertEqual(L.AES_GS.RCON, [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1D, 0x3A])

    def test_shiftrows(self):
        # ligne l tournee a gauche de (l+1) mod 4 : decalages 1, 2, 3, 0
        etat = list(range(16))                 # etat[l + 4c] = l + 4c
        decale = [etat[i] for i in L.AES_GS.PERM]
        self.assertEqual([decale[0 + 4 * c] for c in range(4)], [4, 8, 12, 0])     # ligne 0 : 1 cran
        self.assertEqual([decale[1 + 4 * c] for c in range(4)], [9, 13, 1, 5])     # ligne 1 : 2 crans
        self.assertEqual([decale[2 + 4 * c] for c in range(4)], [14, 2, 6, 10])    # ligne 2 : 3 crans
        self.assertEqual([decale[3 + 4 * c] for c in range(4)], [3, 7, 11, 15])    # ligne 3 : 0 cran

    def test_mixcolumns_inverse(self):
        etat = list(range(16))
        self.assertEqual(L.AES_GS._inv_mix_columns(L.AES_GS._mix_columns(etat)), etat)


class TestStructureSurAESStandard(unittest.TestCase):
    """Avec les parametres FIPS-197, la MEME classe doit redonner le vecteur officiel :
    cela valide tournees, MixColumns, cadencement et ordre des octets."""

    def test_fips197(self):
        aes = L.AES128(L.POLY_AES, L.sbox_aes_standard, (0, 1, 2, 3))
        self.assertEqual(aes.SBOX[0x00], 0x63)
        self.assertEqual(aes.MATRICE_INV_MIX[0], [14, 11, 13, 9])
        chiffre = aes.chiffrer_bloc(KAT_CLE, KAT_CLAIR)
        self.assertEqual(chiffre.hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(aes.dechiffrer_bloc(KAT_CLE, chiffre), KAT_CLAIR)


class TestAESGS(unittest.TestCase):
    def test_kat(self):
        chiffre = L.AES_GS.chiffrer_bloc(KAT_CLE, KAT_CLAIR)
        self.assertEqual(chiffre.hex(), KAT_AES_GS)
        self.assertEqual(L.AES_GS.chiffrer_bloc(bytes(16), bytes(16)).hex(), KAT_AES_GS_ZERO)

    def test_dechiffrement(self):
        for i in range(20):
            cle, bloc = bytes([i] * 16), bytes(range(i, i + 16))
            self.assertEqual(L.AES_GS.dechiffrer_bloc(cle, L.AES_GS.chiffrer_bloc(cle, bloc)), bloc)

    def test_ctr(self):
        nonce = b"\x01" * 8
        for longueur in (0, 1, 15, 16, 17, 100):
            clair = bytes(range(longueur))
            chiffre = L.aes_gs_ctr(KAT_CLE, nonce, clair)
            self.assertEqual(len(chiffre), longueur)
            self.assertEqual(L.aes_gs_ctr(KAT_CLE, nonce, chiffre), clair)
        # le premier bloc de flux est E_k(nonce || 0^64)
        flux = L.aes_gs_ctr(KAT_CLE, nonce, bytes(16))
        self.assertEqual(flux, L.AES_GS.chiffrer_bloc(KAT_CLE, nonce + bytes(8)))

    def test_cbc_bonus(self):
        iv = bytes(range(16, 32))
        for longueur in (0, 5, 16, 33):
            clair = bytes(range(longueur))
            chiffre = L.AES_GS.cbc_chiffrer(KAT_CLE, iv, clair)
            self.assertEqual(len(chiffre) % 16, 0)
            self.assertEqual(L.AES_GS.cbc_dechiffrer(KAT_CLE, iv, chiffre), clair)

    def test_erreurs(self):
        with self.assertRaises(L.ErreurGS):
            L.AES_GS.chiffrer_bloc(b"court", bytes(16))
        with self.assertRaises(L.ErreurGS):
            L.aes_gs_ctr(KAT_CLE, b"123", b"x")


KAT_AES_GS = "537d1ebebed9edc11f98f3b5dae5f73a"
KAT_AES_GS_ZERO = "6ede80f714a41fcfbed54b0c40510f34"

if __name__ == "__main__":
    unittest.main()
