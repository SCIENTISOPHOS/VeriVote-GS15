"""Bloc 3 -- HASH-GS-128 : bourrage, determinisme, avalanche, KAT ; bonus HMAC-GS."""

import unittest

import _chemin  # noqa: F401
import libgs15 as L


def bits_differents(x, y):
    return sum(bin(a ^ b).count("1") for a, b in zip(x, y))


class TestBourrage(unittest.TestCase):
    def test_longueurs(self):
        for n in range(0, 50):
            self.assertEqual((n + len(L.bourrage_md(b"x" * n))) % 16, 0)

    def test_message_aligne_bloc_complet(self):
        bourrage = L.bourrage_md(b"A" * 16)
        self.assertEqual(len(bourrage), 16)                       # un bloc entier ajoute
        self.assertEqual(bourrage, b"\x80" + bytes(7) + (128).to_bytes(8, "big"))

    def test_longueur_en_bits(self):
        self.assertEqual(L.bourrage_md(b"abc")[-8:], (24).to_bytes(8, "big"))
        self.assertEqual(len(L.bourrage_md(b"x" * 8)), 24)        # 8 + 1 + 8 > 16 -> deux blocs


class TestHash(unittest.TestCase):
    def test_taille_et_determinisme(self):
        self.assertEqual(len(L.hash_gs(b"")), 16)
        self.assertEqual(L.hash_gs(b"GS15"), L.hash_gs(b"GS15"))
        self.assertNotEqual(L.hash_gs(b"GS15"), L.hash_gs(b"GS16"))
        self.assertEqual(L.hash_gs("abc"), L.hash_gs(b"abc"))

    def test_construction_mmo(self):
        """Un message de 0 octet = un seul bloc de bourrage M : H = E_IV(M) xor M."""
        M = L.bourrage_md(b"")
        attendu = bytes(a ^ b for a, b in zip(L.AES_GS.chiffrer_bloc(L.IV_HASH, M), M))
        self.assertEqual(L.hash_gs(b""), attendu)

    def test_kat(self):
        self.assertEqual(L.hash_gs_hex(b""), KAT_HASH_VIDE)
        self.assertEqual(L.hash_gs_hex(b"abc"), KAT_HASH_ABC)

    def test_avalanche(self):
        """Inverser 1 bit du message change ~64 bits sur 128 (moyenne sur 300 essais)."""
        total, essais = 0, 0
        for i in range(100):
            message = bytearray(b"VeriVote-GS15 message %03d ..." % i)
            reference = L.hash_gs(bytes(message))
            for bit in (0, 37, 8 * len(message) - 1):
                modifie = bytearray(message)
                modifie[bit // 8] ^= 1 << (bit % 8)
                total += bits_differents(reference, L.hash_gs(bytes(modifie)))
                essais += 1
        moyenne = total / essais
        self.assertTrue(60 <= moyenne <= 68, "moyenne de bits changes = %.2f" % moyenne)


class TestHMAC(unittest.TestCase):
    def test_hmac(self):
        tag = L.hmac_gs(b"cle", b"message")
        self.assertEqual(len(tag), 16)
        self.assertEqual(tag, L.hmac_gs(b"cle", b"message"))
        self.assertNotEqual(tag, L.hmac_gs(b"clf", b"message"))
        self.assertNotEqual(tag, L.hmac_gs(b"cle", b"messagf"))
        self.assertEqual(L.hmac_gs(b"k" * 40, b"m"), L.hmac_gs(L.hash_gs(b"k" * 40), b"m"))

    def test_comparaison_temps_constant(self):
        self.assertTrue(L.egalite_temps_constant(b"abc", b"abc"))
        self.assertFalse(L.egalite_temps_constant(b"abc", b"abd"))
        self.assertFalse(L.egalite_temps_constant(b"abc", b"ab"))


KAT_HASH_VIDE = "f4b187383c215f19d11b533b32375bb0"
KAT_HASH_ABC = "f0a99bd0a7d137325e6364116a220e55"

if __name__ == "__main__":
    unittest.main()
