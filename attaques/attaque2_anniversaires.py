"""
Attaque 2 -- Paradoxe des anniversaires sur HASH-GS tronque a b bits (32 par defaut).

On hache des messages distincts et on range les empreintes tronquees dans une table ;
on s'arrete a la premiere collision. Esperance du nombre d'essais : sqrt(pi/2 * 2^b) ~ 1,25 * 2^(b/2),
a comparer a sqrt(2^32) = 65 536 pour b = 32.
"""

import argparse
import math
import time

import attaques  # noqa: F401
from libgs15 import hash_gs, octets_vers_entier


def chercher_collision(bits, prefixe=b"VeriVote-"):
    """Renvoie (message1, message2, empreinte tronquee, nombre d'essais)."""
    vus = {}
    essai = 0
    while True:
        message = prefixe + str(essai).encode()
        tronque = octets_vers_entier(hash_gs(message)) >> (128 - bits)   # b bits de poids fort
        if tronque in vus:
            return vus[tronque], message, tronque, essai + 1
        vus[tronque] = message
        essai += 1


def main(argv=None):
    parseur = argparse.ArgumentParser(description="Collision sur HASH-GS tronque")
    parseur.add_argument("--bits", type=int, default=32)
    parseur.add_argument("--repetitions", type=int, default=1, help="nombre de collisions a chercher (moyenne)")
    args = parseur.parse_args(argv)

    attendu = math.sqrt(math.pi / 2 * 2 ** args.bits)
    essais_total, duree_totale = 0, 0.0
    for rep in range(args.repetitions):
        debut = time.perf_counter()
        m1, m2, tronque, essais = chercher_collision(args.bits, prefixe=b"VeriVote-%d-" % rep)
        duree = time.perf_counter() - debut
        essais_total += essais
        duree_totale += duree
        print("Collision %d : %r et %r -> %0*x (%d essais, %.1f s)"
              % (rep + 1, m1, m2, (args.bits + 3) // 4, tronque, essais, duree))
        assert m1 != m2 and hash_gs(m1) != hash_gs(m2)
    moyenne = essais_total / args.repetitions
    cout_hash = duree_totale / essais_total
    print("\nEssais moyens : %.0f ; sqrt(2^%d) = %.0f ; esperance sqrt(pi/2 . 2^%d) = %.0f"
          % (moyenne, args.bits, 2 ** (args.bits / 2), args.bits, attendu))
    print("Cout mesure d'un hachage : %.1f microsecondes" % (cout_hash * 1e6))
    for b in (64, 128, 256):
        essais = 2 ** (b / 2)
        print("  empreinte de %3d bits : ~2^%d hachages ~ %.2e s ~ %.2e annees (a cette vitesse)"
              % (b, b // 2, essais * cout_hash, essais * cout_hash / 3.15e7))
    print("=> pour 128 bits de securite face aux collisions il faut des empreintes de 256 bits ;")
    print("   HASH-GS (128 bits) n'offre que 64 bits de securite en collision.")


if __name__ == "__main__":
    main()
