# VeriVote-GS15 : vote électronique vérifiable

Projet GS15 (automne 2026-2027), par ANJOUENEYA MOUANSIE Mahomed Arafat et FOTSO NKOUNGA Joel.

Les bulletins sont chiffrés avec ElGamal, signés avec DSA et rangés dans une urne publique chaînée par
hachage. On additionne les votes **sans jamais déchiffrer un bulletin**, et n'importe qui peut tout
revérifier avec la commande `audit`.

Python 3.10 ou plus, bibliothèque standard uniquement : il n'y a rien à installer. Aucune bibliothèque de
cryptographie : tout est écrit dans `blocs/`.

**Sommaire** : [1. Démarrage rapide](#1-démarrage-rapide) · [2. Chaque fichier](#2-chaque-fichier) ·
[3. Chaque commande](#3-chaque-commande) · [4. Fichiers d'une élection](#4-les-fichiers-dune-élection) ·
[5. Lire l'audit](#5-lire-laudit-ligne-par-ligne) · [6. Tests et attaques](#6-tests-et-attaques) ·
[7. Ressources et IA](#7-ressources-et-usage-de-lia)

## 1. Démarrage rapide

Ouvrir un terminal dans le dossier du projet et lancer ces lignes **dans l'ordre** :

```
python -m verivote setup --question "Approuvez-vous le projet ?" --nb-electeurs 3 --dossier data/oral
python -m verivote vote --dossier data/oral --cles data/oral/cles/E1.json --choix OUI
python -m verivote vote --dossier data/oral --cles data/oral/cles/E2.json --choix NON
python -m verivote vote --dossier data/oral --cles data/oral/cles/E3.json --choix OUI
python -m verivote tally --dossier data/oral
python -m verivote archive --dossier data/oral
python gsaudit.py --dossier data/oral --cle-archive data/oral/secrets/archive_rabin.json
```

| Ligne | Ce qu'elle fait |
|---|---|
| 1. `setup` | Crée l'élection dans `data/oral` : les paramètres, toutes les clés et 3 électeurs (E1, E2, E3). |
| 2. `vote` (E1) | E1 vote OUI : le vote est chiffré, signé avec la clé de E1, puis ajouté à l'urne. |
| 3. `vote` (E2) | E2 vote NON, de la même façon. |
| 4. `vote` (E3) | E3 vote OUI. |
| 5. `tally` | Multiplie les bulletins chiffrés et déchiffre seulement le total. Résultat attendu : NON 1, OUI 2. |
| 6. `archive` | Chiffre l'urne et le procès-verbal dans `archive.bin`. |
| 7. `gsaudit.py` | Revérifie tout. La dernière ligne doit être `VERDICT : AUDIT RÉUSSI`. |

Si une étape manque, la suivante affiche « fichier introuvable ». Pour recommencer, ajouter `--ecraser` à
la ligne 1.

**Pour tout voir en une seule commande :** `python -m verivote simulate`

## 2. Chaque fichier

### À la racine

| Fichier | Rôle |
|---|---|
| `libgs15.py` | Rassemble les 7 blocs : les autres fichiers écrivent `from libgs15 import ...`. |
| `gsaudit.py` | Raccourci vers `python -m verivote audit`. |
| `lancer_tests.py` | Lance tous les tests, plusieurs groupes à la fois. |
| `demo_oral.py` | Démonstration pour la soutenance : joue une élection dans `data/demo`, puis modifie un bulletin pour faire échouer l'audit. |
| `electeurs.json` | Exemple de liste d'électeurs pour `setup --electeurs`. |
| `rapport.pdf`, `rapport.docx` | Le rapport (2 pages), et sa version modifiable. |
| `rapport_detaille.pdf`, `rapport_detaille.docx` | La version longue (12 pages), avec les annexes. |
| `Soutenance_VeriVote.pptx` | La présentation, avec le texte à dire dans les notes. |
| `.gitignore` | Ce que Git ne doit pas enregistrer : surtout `data/`, qui contient des clés secrètes. |

### `blocs/` : la cryptographie

| Fichier | Rôle |
|---|---|
| `bloc1_arithmetique.py` | Conversions entier/octets, pgcd, Bézout, inverse, exponentiation rapide, Miller-Rabin, premiers sûrs. |
| `bloc2_aes.py` | AES-GS-128 et ses modes : CTR (obligatoire), CBC et ECB (bonus). |
| `bloc3_hachage.py` | HASH-GS, qui résume un message en 16 octets, et HMAC-GS, sa version avec clé. |
| `bloc4_alea.py` | KDF-GS, qui dérive des octets d'un secret, et DRBG-GS, le générateur d'aléa. |
| `bloc5_elgamal.py` | Chiffrement des votes, produit des bulletins, BSGS pour lire le total, preuve de Chaum-Pedersen. |
| `bloc6_rabin.py` | Met la clé de l'archive sous enveloppe. |
| `bloc7_dsa.py` | Signe et vérifie. Le nombre secret k est calculé à partir de la clé et du message. |

### `verivote/` : l'élection

| Fichier | Rôle |
|---|---|
| `__main__.py` | La ligne de commande : lit les options et appelle la bonne phase. |
| `formats.py` | Outils communs : lire et écrire le JSON, refuser les données absurdes, signer, mesurer le temps. |
| `phase1_creation.py` | `setup` et `keygen` : paramètres, clés, registre des électeurs certifiés. |
| `phase2_vote.py` | `vote` : fabrique le bulletin chiffré et signé. |
| `phase3_bordereau.py` | L'urne : ajoute une ligne, calcule et vérifie la chaîne de hachage. |
| `phase4_depouillement.py` | `tally` : trie les bulletins, les multiplie, déchiffre le total, publie le procès-verbal. |
| `phase5_archivage.py` | `archive` et `ouvrir-archive`. |
| `phase6_audit.py` | `audit` : les 19 contrôles et le verdict. |
| `simulation.py` | `simulate` : une élection complète avec des fraudes volontaires. |

### `attaques/`, `tests/` et `docs/`

| Fichier | Rôle |
|---|---|
| `attaques/attaque1` à `attaque4` | Les quatre attaques du sujet (voir la partie 6). |
| `attaques/analyse5_rabin.py`, `analyse6_drbg.py` | Deux analyses en plus : faiblesse de l'enveloppe Rabin et biais du générateur. |
| `attaques/bonus_image.py` | Une image chiffrée en ECB puis en CTR. |
| `tests/test_bloc1.py` à `test_bloc7.py` | Un fichier de tests par bloc, avec les valeurs de contrôle du sujet. |
| `tests/test_protocole.py`, `test_audit.py`, `test_cli.py` | Les phases, l'audit de fichiers falsifiés et les commandes. |
| `tests/test_robustesse.py` | Des centaines de fichiers abîmés : le programme ne doit jamais planter. |
| `tests/test_attaques.py` | Vérifie que chaque attaque donne le résultat annoncé. |
| `docs/Documentation_VeriVote.pdf` | **Explique tout le code, fonction par fonction.** À lire pour comprendre le projet. |
| `docs/source/`, `docs/generer_documentation.py` | Les textes de ce PDF et le programme qui le fabrique. |

## 3. Chaque commande

Toutes commencent par `python -m verivote`. Ajouter `--help` affiche l'aide, par exemple
`python -m verivote vote --help`.

**Option commune : `--dossier`.** C'est le dossier de l'élection. Sans elle, le programme prend le dossier du
fichier donné par `--election`, sinon `data` (et `data/simulation` pour `simulate`). Les options
`--election`, `--registre`, `--board`, `--resultat`, `--archive` et `--archivage` servent seulement à indiquer
un fichier rangé ailleurs.

### `setup` : créer une élection

| Option | Explication |
|---|---|
| `--question "..."` | La question posée. Obligatoire. |
| `--choix NON OUI` | Les réponses possibles. Par défaut : NON et OUI. |
| `--nb-electeurs 3` | Crée E1, E2, E3. Par défaut : 20 électeurs. |
| `--electeurs electeurs.json` | À la place : lit les noms dans un fichier. |
| `--scrutateurs 3` | Nombre de scrutateurs qui se partagent la clé. Par défaut : 3. |
| `--demo` | Nombres de 128 bits, rapide. C'est le mode par défaut. Ne protège pas une vraie élection. |
| `--production` | Nombres de 1024 bits, plus lent. |
| `--ecraser` | Remplace l'élection qui existe déjà dans le dossier. |

### `keygen` : inscrire un électeur de plus

| Option | Explication |
|---|---|
| `--nom E4` | Le nom du nouvel électeur. Obligatoire. Sa clé est créée, puis certifiée par l'autorité. |

### `vote` : voter

| Option | Explication |
|---|---|
| `--cles data/oral/cles/E1.json` | Le fichier de clés de l'électeur : c'est lui qui dit qui vote. Obligatoire. |
| `--choix OUI` | Le vote. Obligatoire. |

Un électeur peut voter plusieurs fois : seul son dernier bulletin valable compte. Le reçu affiché est
l'empreinte de l'urne juste après son vote.

### `tally`, `archive` : dépouiller, archiver

Ces deux commandes demandent seulement `--dossier`. `tally` affiche le nombre de bulletins retenus et
exclus, puis les voix. `archive` se lance après `tally`.

### `audit` (ou `gsaudit.py`) : tout vérifier

| Option | Explication |
|---|---|
| `--cle-archive .../secrets/archive_rabin.json` | Facultatif. Permet de vérifier aussi le contenu de l'archive. Sans elle, ce contrôle est « NON ÉVALUÉ », sans faire échouer l'audit. |

### `ouvrir-archive` : relire l'archive

| Option | Explication |
|---|---|
| `--cle-archive .../secrets/archive_rabin.json` | La clé secrète d'archive. Obligatoire. |
| `--sortie data/restaure` | Le dossier où écrire les fichiers retrouvés. Obligatoire. |

### `simulate` : simuler une élection complète

| Option | Explication |
|---|---|
| `--electeurs 1000` | Nombre d'électeurs. Par défaut : 25. |
| `--erreur 0.05` | Part d'incidents, de 0 à 1 : ici 5 % de fraudes et d'erreurs. Par défaut : 0.1. |
| `--graine soutenance` | Un mot quelconque : le même mot rejoue les mêmes votes et les mêmes incidents. |
| `--demo`, `--production`, `--scrutateurs` | Comme pour `setup`. |

### Codes de retour

| Code | Signification |
|---|---|
| `0` | Tout s'est bien passé. |
| `1` | L'audit ou la simulation a échoué. |
| `2` | Erreur : fichier introuvable, option incorrecte, données invalides. |

## 4. Les fichiers d'une élection

| Fichier | Contenu | Public ? |
|---|---|---|
| `election.json` | Question, choix, paramètres p, q, g, clés publiques, signature de l'autorité | Oui |
| `registre.json` | Les électeurs et leur clé publique, certifiés par l'autorité | Oui |
| `board.jsonl` | L'urne : une ligne par bulletin | Oui |
| `resultat.json` | Le procès-verbal : totaux, exclusions, preuves, signature | Oui |
| `archive.bin` | L'urne et le procès-verbal, chiffrés | Oui |
| `archivage.json` | Taille, empreinte et enveloppe de la clé de l'archive | Oui |
| `cles/` | Les clés secrètes des électeurs | **Non** |
| `secrets/` | Les clés secrètes de l'autorité, des scrutateurs et de l'archive | **Non** |

**Une ligne de `board.jsonl`**, champ par champ :

| Champ | Explication |
|---|---|
| `a`, `b` | Le vote chiffré : une valeur par choix possible. |
| `electeur` | Le nom de l'électeur. On sait qui a voté, pas ce qu'il a voté. |
| `election` | L'identifiant de l'élection : empêche de réutiliser un bulletin ailleurs. |
| `num` | Le numéro de ligne, compté à partir de 0 : empêche de recopier un bulletin plus loin. |
| `sig` | La signature de l'électeur. |
| `h` | L'empreinte de tout ce qui précède : c'est le chaînage. |

## 5. Lire l'audit ligne par ligne

Chaque ligne commence par `OK`, `ÉCHEC` (avec la cause) ou `NON ÉVALUÉ`.

| Ligne affichée | Ce qui est vérifié |
|---|---|
| Lecture d'election.json | Le fichier existe et il est bien formé. |
| Signature d'election.json | L'autorité l'a signé. |
| Paramètres p, q, g | p est un premier sûr et g a le bon ordre. |
| Clés publiques | La clé de l'élection est le produit des clés des scrutateurs. |
| Registre des électeurs | Chaque électeur est certifié par l'autorité. |
| Chaîne de hachage du bordereau | Aucune ligne n'a été modifiée, supprimée ou déplacée. |
| Vérification de chaque bulletin | Signature, électeur, numéro, appartenance au groupe ; compte les retenus et les exclus. |
| Lecture du procès-verbal | `resultat.json` est bien formé. |
| Signature du procès-verbal | L'autorité l'a signé. |
| PV : même bordereau | L'urne publiée est bien celle qui a été dépouillée. |
| PV : mêmes bulletins | Les bulletins retenus et exclus sont les mêmes. |
| PV : produit homomorphe | Le produit des bulletins retenus est juste. |
| PV : preuves des scrutateurs | Chaque scrutateur a déchiffré correctement (Chaum-Pedersen). |
| PV : totaux | Les totaux annoncés correspondent au déchiffrement. |
| PV : somme des voix | Il y a autant de voix que de bulletins retenus. |
| Signature d'archivage.json | L'autorité l'a signé. |
| Empreinte d'archive.bin | L'archive n'a pas été modifiée. |
| Archive à jour | L'urne et le procès-verbal n'ont pas changé depuis l'archivage. |
| Déchiffrement de l'archive | L'archive s'ouvre et contient les mêmes fichiers (avec `--cle-archive`). |

## 6. Tests et attaques

| Commande | Ce qu'elle fait |
|---|---|
| `python lancer_tests.py` | Lance les 114 tests. |
| `python -m attaques.attaque1_nonce_dsa` | Deux signatures avec le même k : retrouve la clé secrète. |
| `python -m attaques.attaque2_anniversaires` | Trouve deux messages de même empreinte, tronquée à 32 bits. |
| `python -m attaques.attaque3_graine_faible` | Devine une graine trop petite, lit un vote et forge un bulletin. |
| `python -m attaques.attaque3_graine_faible --bits 20` | La même avec 2^20 graines, comme dans le sujet : jusqu'à quelques minutes. |
| `python -m attaques.attaque4_bordereau` | Modifie, supprime et échange des lignes : montre ce que l'audit détecte. |
| `python -m attaques.analyse5_rabin` | Ouvre l'enveloppe Rabin de 1024 bits sans la clé privée. |
| `python -m attaques.analyse6_drbg` | Mesure le biais des premières sorties du générateur. |
| `python -m attaques.bonus_image` | Écrit trois images dans `data/image` : originale, ECB et CTR. |
| `python docs/generer_documentation.py` | Refait le PDF explicatif (demande Chrome ou Edge). |

## 7. Ressources et usage de l'IA

Sujet GS15 ; FIPS-197 (AES) ; FIPS-186 (DSA) ; RFC 2104 (HMAC) ; RFC 6979 (nonce déterministe) ; Menezes,
van Oorschot et Vanstone, *Handbook of Applied Cryptography* ; Chaum et Pedersen (1992) ; Cramer, Gennaro et
Schoenmakers (1997).

Nous avons utilisé une IA générative, Claude (Anthropic), pour écrire le code des sept blocs, des six phases
et des attaques, ainsi que les tests, la documentation et le rapport. Nous avons dirigé le travail, lancé le
programme et étudié son fonctionnement. Nous restons responsables du contenu rendu.
