"""Bloc 2 : AES-GS-128."""

import os
import unittest

from libgs15 import (
    AES, AES_GS, POLY_AES, ErreurGS, aes_cbc_chiffrer, aes_cbc_dechiffrer, aes_ctr, aes_ecb,
    entier_vers_octets, gf_inverse, gf_mult, sbox_aes, sbox_gs, xor_octets,
)

CLE = bytes(range(16))
CLAIR = bytes.fromhex("00112233445566778899aabbccddeeff")


class TestCorps(unittest.TestCase):
    def test_sujet(self):
        """Test 1 du sujet."""
        self.assertEqual(gf_mult(2, 0x80), 0x1D)
        self.assertEqual(gf_mult(3, 0x80), 0x9D)
        self.assertEqual(gf_mult(2, 0x53), 0xA6)
        self.assertEqual(gf_inverse(2), 0x8E)

    def test_inverses(self):
        self.assertEqual(gf_inverse(0), 0)
        for x in range(1, 256):
            self.assertEqual(gf_mult(x, gf_inverse(x)), 1)


class TestTables(unittest.TestCase):
    def test_sbox(self):
        self.assertEqual([sbox_gs(x) for x in (0, 1, 2)], [0x5A, 0x58, 0x47])
        self.assertEqual(sorted(AES_GS.SBOX), list(range(256)))
        self.assertTrue(all(AES_GS.INV_SBOX[AES_GS.SBOX[x]] == x for x in range(256)))

    def test_rcon(self):
        """Test 2 du sujet."""
        self.assertEqual(bytes(AES_GS.RCON).hex(), "01020408102040801d3a")

    def test_shift_rows(self):
        etat = AES_GS.shift_rows(list(range(16)))
        self.assertEqual(etat[0::4], [4, 8, 12, 0])             # ligne 0 : décalée de 1
        self.assertEqual(etat[1::4], [9, 13, 1, 5])             # ligne 1 : décalée de 2
        self.assertEqual(etat[2::4], [14, 2, 6, 10])            # ligne 2 : décalée de 3
        self.assertEqual(etat[3::4], [3, 7, 11, 15])            # ligne 3 : inchangée

    def test_mix_columns_inverse(self):
        etat = list(os.urandom(16))
        self.assertEqual(AES_GS.mix_columns(AES_GS.mix_columns(etat), (14, 11, 13, 9)), etat)


class TestBloc(unittest.TestCase):
    def test_structure_validee_par_fips197(self):
        """Avec le polynôme, la S-box et les décalages officiels, on retrouve l'AES officiel."""
        aes = AES(POLY_AES, sbox_aes, (0, 1, 2, 3))
        chiffre = aes.chiffrer_bloc(aes.sous_cles(CLE), CLAIR)
        self.assertEqual(chiffre.hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(aes.dechiffrer_bloc(aes.sous_cles(CLE), chiffre), CLAIR)

    def test_vecteurs_aes_gs(self):
        """Valeurs de référence du projet : elles ne doivent jamais changer."""
        self.assertEqual(AES_GS.chiffrer_bloc(AES_GS.sous_cles(CLE), CLAIR).hex(),
                         "537d1ebebed9edc11f98f3b5dae5f73a")
        self.assertEqual(AES_GS.chiffrer_bloc(AES_GS.sous_cles(bytes(16)), bytes(16)).hex(),
                         "6ede80f714a41fcfbed54b0c40510f34")

    def test_dechiffrement(self):
        for _ in range(20):
            sous_cles, bloc = AES_GS.sous_cles(os.urandom(16)), os.urandom(16)
            self.assertEqual(AES_GS.dechiffrer_bloc(sous_cles, AES_GS.chiffrer_bloc(sous_cles, bloc)), bloc)

    def test_tailles(self):
        self.assertRaises(ErreurGS, AES_GS.sous_cles, b"court")
        self.assertRaises(ErreurGS, AES_GS.chiffrer_bloc, AES_GS.sous_cles(CLE), b"court")


class TestModes(unittest.TestCase):
    def test_ctr(self):
        nonce = b"nonce---"
        for longueur in (0, 1, 15, 16, 17, 100):
            clair = os.urandom(longueur)
            chiffre = aes_ctr(CLE, nonce, clair)
            self.assertEqual(len(chiffre), longueur)
            self.assertEqual(aes_ctr(CLE, nonce, chiffre), clair)

    def test_ctr_flux(self):
        """Le flux du bloc i est bien E_k(nonce || i)."""
        flux = aes_ctr(CLE, b"nonce---", bytes(48))
        bloc2 = AES_GS.chiffrer_bloc(AES_GS.sous_cles(CLE), b"nonce---" + entier_vers_octets(2, 8))
        self.assertEqual(flux[32:48], bloc2)

    def test_cbc(self):
        iv = os.urandom(16)
        for longueur in (0, 1, 15, 16, 17, 100):
            clair = os.urandom(longueur)
            self.assertEqual(aes_cbc_dechiffrer(CLE, iv, aes_cbc_chiffrer(CLE, iv, clair)), clair)
        self.assertRaises(ErreurGS, aes_cbc_dechiffrer, CLE, iv, b"123")

    def test_cbc_premier_bloc(self):
        iv = os.urandom(16)
        attendu = AES_GS.chiffrer_bloc(AES_GS.sous_cles(CLE), xor_octets(CLAIR, iv))
        self.assertEqual(aes_cbc_chiffrer(CLE, iv, CLAIR)[:16], attendu)

    def test_ecb_montre_les_repetitions(self):
        chiffre = aes_ecb(CLE, CLAIR * 2)
        self.assertEqual(chiffre[:16], chiffre[16:32])
        flux = aes_ctr(CLE, b"nonce---", CLAIR * 2)
        self.assertNotEqual(flux[:16], flux[16:32])


if __name__ == "__main__":
    unittest.main()
