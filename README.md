# VeriVote-GS15 : vote électronique vérifiable

Projet GS15 (automne 2026). Les bulletins sont chiffrés avec ElGamal, signés avec DSA et rangés dans une
urne publique chaînée par hachage. On additionne les votes **sans jamais déchiffrer un bulletin**, et
n'importe qui peut tout revérifier avec la commande `audit`.

Python 3.10 ou plus, bibliothèque standard uniquement. Aucune bibliothèque de cryptographie : tout est
écrit dans `blocs/`.

**Pour comprendre le projet et le code : [docs/Documentation_VeriVote.pdf](docs/Documentation_VeriVote.pdf).**

## Organisation

```
blocs/                    la cryptographie, un fichier par bloc du sujet
  bloc1_arithmetique.py     pgcd, inverse, exponentiation, Miller-Rabin
  bloc2_aes.py              AES-GS-128, modes CTR, CBC, ECB
  bloc3_hachage.py          HASH-GS, HMAC-GS
  bloc4_alea.py             KDF-GS, DRBG-GS
  bloc5_elgamal.py          ElGamal exponentiel, BSGS, preuve de Chaum-Pedersen
  bloc6_rabin.py            enveloppe de la clé d'archive
  bloc7_dsa.py              signature
libgs15.py                rassemble les 7 blocs
verivote/                 l'élection, un fichier par phase
  formats.py                fichiers JSON, vérification des entrées, signatures
  phase1_creation.py ... phase6_audit.py
  simulation.py             élection automatique avec incidents
  __main__.py               ligne de commande
gsaudit.py                raccourci vers l'audit
attaques/                 attaques 1 à 4, analyses 5 (Rabin) et 6 (DRBG), bonus image
tests/  lancer_tests.py   tests automatiques
docs/                     PDF explicatif, ses textes et son générateur
data/                     fichiers d'une élection (créés par setup, jamais versionnés)
```

## Utilisation

```
python -m verivote setup --question "Approuvez-vous le projet ?" --nb-electeurs 5 --dossier data/oral
python -m verivote vote --election data/oral/election.json --cles data/oral/cles/E1.json --choix OUI
python -m verivote tally --election data/oral/election.json
python -m verivote archive --election data/oral/election.json
python gsaudit.py --dossier data/oral --cle-archive data/oral/secrets/archive_rabin.json
python -m verivote simulate --help
```

Autres commandes : `keygen` (inscrire un électeur) et `ouvrir-archive`. `--demo` utilise p de 128 bits
(rapide), `--production` p de 1024 bits. Codes de retour : 0 = succès, 1 = audit ou simulation en échec,
2 = erreur.

## Tests et attaques

```
python lancer_tests.py
python -m attaques.attaque1_nonce_dsa
python -m attaques.attaque2_anniversaires
python -m attaques.attaque3_graine_faible          (--bits 20 : version du sujet, 1 à 3 minutes)
python -m attaques.attaque4_bordereau
python -m attaques.analyse5_rabin
python -m attaques.analyse6_drbg
python -m attaques.bonus_image
python docs/generer_documentation.py               (refait le PDF ; demande Chrome ou Edge)
```

## Ressources et usage de l'IA

Sujet GS15 ; FIPS-197 (AES) ; FIPS-186 (DSA) ; RFC 6979 ; Menezes, van Oorschot et Vanstone, *Handbook of
Applied Cryptography* ; Chaum et Pedersen (1992) ; Cramer, Gennaro et Schoenmakers (1997).

Le code et la documentation ont été écrits avec l'aide d'une IA générative (Claude, Anthropic). Le sujet
l'autorise à condition de le déclarer : à reprendre dans le rapport.
