# VeriVote-GS — vote électronique vérifiable (GS15, A2026)

Plateforme de vote homomorphe : bulletins chiffrés par ElGamal-GS exponentiel, signés par DSA-GS,
chaînés par HASH-GS dans un bordereau public, dépouillés sans jamais déchiffrer un bulletin
individuel, archivés par AES-GS-CTR + Rabin-GS, et entièrement ré-auditables par n'importe qui.

Aucune bibliothèque cryptographique : tout est implémenté dans `libgs15.py` (Python 3.10+, bibliothèque
standard uniquement).

## Arborescence

```
libgs15.py            socle cryptographique (blocs 1 à 7 + bonus)
verivote/             protocole et application
  __main__.py           interface en ligne de commande (python -m verivote ...)
  formats.py            JSON canonique, validation des entrées, signatures d'objets
  protocole.py          phases 1 à 5 : setup, vote, bordereau, dépouillement, archivage
  audit.py              phase 6 : audit complet (verdict OK / ECHEC + cause)
  simulation.py         simulation avec événements adverses et statistiques de temps
tests/                un module de tests par primitive + protocole (71 tests)
attaques/             laboratoires d'attaque 1 à 4 (+ 5 : analyse Rabin)
docs/                 documentation détaillée (Documentation_VeriVote.pdf) et son générateur
data/                 fichiers d'une élection (créés par setup)
```

## Utilisation

```
python -m verivote setup --question "Approuvez-vous le projet ?" --electeurs electeurs.json --demo
python -m verivote keygen --id E6                      # inscrire un électeur supplémentaire
python -m verivote vote --cles data/cles/E1.json --choix OUI
python -m verivote tally
python -m verivote archive
python -m verivote audit --cle-archive data/secrets/archive_rabin.json
python -m verivote ouvrir-archive --cle-archive data/secrets/archive_rabin.json
python -m verivote simulate --electeurs 25 --erreur 0.1 [--production] [--graine abc]
```

`--demo` : p de 128 bits (rapide) ; `--production` : p de 1024 bits, Rabin et DRBG de 1024 bits.
Codes de retour : 0 succès, 1 audit/simulation en échec, 2 erreur (avec diagnostic).

## Tests et attaques

```
python -m unittest discover -s tests -v
python -m attaques.attaque1_nonce_dsa
python -m attaques.attaque2_anniversaires --bits 32
python -m attaques.attaque3_graine_faible --bits 16        (--bits 20 : version du sujet, ~5-10 min)
python -m attaques.attaque4_bordereau
python -m attaques.attaque5_rabin_sans_reduction
```

## Ressources

Sujet GS15 (R. Cogranne) ; FIPS-197 (AES, vecteur de validation) ; FIPS-186 (DSA) ;
Menezes, van Oorschot, Vanstone, *Handbook of Applied Cryptography* (ch. 4 Miller-Rabin, ch. 8 Rabin,
ch. 9 Matyas-Meyer-Oseas, ch. 5 BBS) ; Chaum & Pedersen (1992) ; Cramer, Gennaro, Schoenmakers (1997)
pour le vote homomorphe. Code écrit avec l'aide d'une IA générative (Claude, Anthropic), comme
l'autorise le sujet — à mentionner dans le rapport.
