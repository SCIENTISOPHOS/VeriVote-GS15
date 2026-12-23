"""Bloc 3 : HASH-GS-128 et HMAC-GS."""

import os
import unittest

from libgs15 import AES_GS, IV_HASH, bourrage_md, egalite_sure, hash_gs, hmac_gs, xor_octets


class TestHachage(unittest.TestCase):
    def test_bourrage(self):
        for longueur in range(0, 70):
            bourrage = bourrage_md(longueur)
            self.assertEqual((longueur + len(bourrage)) % 16, 0)
            self.assertEqual(bourrage[0], 0x80)
            self.assertEqual(int.from_bytes(bourrage[-8:], "big"), 8 * longueur)
            self.assertLessEqual(len(bourrage), 24)

    def test_vecteurs(self):
        self.assertEqual(hash_gs(b"").hex(), "f4b187383c215f19d11b533b32375bb0")
        self.assertEqual(hash_gs(b"abc").hex(), "f0a99bd0a7d137325e6364116a220e55")

    def test_definition(self):
        """Pour un message d'un seul bloc : H = E_IV(bloc) XOR bloc."""
        bloc = b"abc" + bourrage_md(3)
        self.assertEqual(hash_gs(b"abc"),
                         xor_octets(AES_GS.chiffrer_bloc(AES_GS.sous_cles(IV_HASH), bloc), bloc))

    def test_deterministe(self):
        message = os.urandom(50)
        self.assertEqual(hash_gs(message), hash_gs(message))

    def test_avalanche(self):
        """Changer 1 bit du message change environ 64 bits sur 128."""
        total = 0
        for i in range(200):
            message = bytearray(os.urandom(40))
            avant = hash_gs(bytes(message))
            message[i % 40] ^= 1 << (i % 8)
            apres = hash_gs(bytes(message))
            total += sum(bin(a ^ b).count("1") for a, b in zip(avant, apres))
        self.assertTrue(60 < total / 200 < 68, total / 200)


class TestHmac(unittest.TestCase):
    def test_depend_de_tout(self):
        reference = hmac_gs(b"cle", b"message")
        self.assertEqual(len(reference), 16)
        self.assertNotEqual(reference, hmac_gs(b"clf", b"message"))
        self.assertNotEqual(reference, hmac_gs(b"cle", b"messagf"))

    def test_cle_longue(self):
        """Une clé de plus de 16 octets est remplacée par son empreinte."""
        self.assertEqual(hmac_gs(b"x" * 40, b"m"), hmac_gs(hash_gs(b"x" * 40), b"m"))

    def test_egalite_sure(self):
        self.assertTrue(egalite_sure(b"abc", b"abc"))
        self.assertFalse(egalite_sure(b"abc", b"abd"))
        self.assertFalse(egalite_sure(b"abc", b"abcd"))


if __name__ == "__main__":
    unittest.main()
