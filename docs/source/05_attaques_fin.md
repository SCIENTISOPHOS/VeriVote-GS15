#! Partie D - Attaquer, tester, défendre | Les attaques du sujet, les tests, les limites et la préparation de la soutenance

# Les attaques

Le sujet demande d'attaquer son propre système. Chaque attaque est un petit programme indépendant, idéal pour la démonstration en direct.

## Attaque 1 : le même k pour deux signatures

:::idee L'idée
Deux signatures avec le même $k$ ont le même $r$. On a donc deux équations avec deux inconnues, $k$ et $x$ :
$s1 = (e1 + x r)/k$ et $s2 = (e2 + x r)/k$. En soustrayant, $x r$ disparaît : $s1 − s2 = (e1 − e2)/k$. On trouve $k$, puis $x$.
:::

@code a1 retrouver_cle
if r1 != r2 => Si les r sont différents, l'attaque ne s'applique pas.
k = (e1 - e2) * inverse_mod(s1 - s2, q) % q => k = (e1 − e2) / (s1 − s2).
x = (s1 * k - e1) * inverse_mod(r1, q) % q => De s1 × k = e1 + x × r, on tire x.

:::ex Test 6 du sujet, à la main (q = 11)
Signatures (9, 9) pour e = 7 et (9, 7) pour e' = 8. $k$ = (7 − 8)/(9 − 7) = −1/2 = 10 × 6 = 60 = **5**. $x$ = (9 × 5 − 7)/9 = 38/9 = 5 × 5 = 25 = **3**. (L'inverse de 2 est 6, celui de 9 est 5.)
:::

@code a1 main
signature1 = dsa_signer_avec_k(dom, x, e1, k) => La victime commet l'erreur : même k pour deux messages.
k_trouve, x_trouve = retrouver_cle => L'attaquant n'utilise que des données publiques.
puissance(dom.g, x_trouve, dom.p) == y => La vérification demandée par le sujet : g^x = y.
fausse_signature = dsa_signer(dom, x_trouve, faux) => Avec la clé volée, il signe ce qu'il veut.

```sortie
python -m attaques.attaque1_nonce_dsa
```

**Conclusion.** Avec le $k$ déterministe de DSA-GS, deux messages différents donnent deux $k$ différents : l'erreur devient impossible.

## Attaque 2 : le paradoxe des anniversaires

:::idee L'idée
Dans un groupe de 23 personnes, il y a une chance sur deux que deux d'entre elles aient le même anniversaire, alors qu'il y a 365 jours. De même, avec une empreinte de $b$ bits, on trouve deux messages de même empreinte après environ $2^{b/2}$ essais, et non $2^b$.
:::

:::attention Une coquille dans le sujet
Le sujet dit de tronquer « à 320 bits » et de comparer à √(2^32). Notre empreinte ne fait que 128 bits : il faut lire **32 bits**. À signaler dans ton rapport.
:::

@code a2 empreinte_tronquee
return octets_vers_entier(hash_gs(message)) >> (128 - bits) => On ne garde que les premiers bits de l'empreinte.

@code a2 chercher_collision
message = b"%s-%d" % (prefixe, essais) => Des messages tous différents.
if empreinte in deja_vus => Cette empreinte est déjà apparue : collision !
deja_vus[empreinte] = message => Sinon on la mémorise.

@code a2 main
math.sqrt(math.pi / 2 * 2 ** bits) => La théorie : en moyenne √(π/2 × 2^b), soit 1,25 × 2^(b/2).

```sortie
python -m attaques.attaque2_anniversaires --bits 32
```

Ici on a eu de la chance : une seule recherche varie beaucoup d'un essai à l'autre. En moyenne sur 20 recherches à 20 bits :

```sortie
python -m attaques.attaque2_anniversaires --bits 20 --repetitions 20
garder Moyenne|racine|Théorie
```

**Conclusion.** Pour qu'une collision soit hors de portée ($2^{128}$ essais), il faut une empreinte de **256 bits**. Notre HASH-GS de 128 bits n'offre que $2^{64}$.

## Attaque 3 : une graine trop petite

:::idee L'idée
Un DRBG est déterministe : même graine, même suite. Si la graine n'a que $2^{20}$ valeurs possibles (environ un million), on les essaie **toutes**. Dès qu'on retrouve un morceau connu de la suite, on connaît tout le reste : clés, aléas, votes.
:::

@code a3 muet
"""Remplace print => Remplace `print` pour cacher les messages des phases normales.

@code a3 drbg_faible
return DRBG(n, nonce=entier_vers_octets(valeur, 3)) => L'appareil défectueux : une graine de 3 octets, tirée dans un petit ensemble.

@code a3 retrouver_graine
for valeur in range(2 ** bits) => On essaie toutes les graines.
if drbg_faible(n, valeur).octets(8) == nonce_public => On compare aux 8 octets que l'appareil avait rendus publics.

@code a3 dechiffrer_avec_r
r = drbg.entier(1, dom.q - 1) => On rejoue les tirages : on obtient le **même r** que la victime.
masque = puissance(election["h"], r, dom.p) => Avec r, on calcule le masque $h^r$ sans aucune clé secrète.
== dom.g => Si b / masque vaut g, c'est g^1 : la case contient un 1. On lit le vote.

@code a3 main
appareil = drbg_faible(n, secret) => La victime utilise l'appareil défectueux pour sa clé et son vote.
graine, essais = retrouver_graine => L'attaquant retrouve la graine par force brute.
cles_volees = creer_cles_electeur => En rejouant la suite, il obtient la clé de signature de la victime.
bordereau.ajouter(creer_bulletin(election, dom, cles_volees => Il dépose un faux bulletin, parfaitement signé.
auditer(chemins).succes => L'audit ne voit rien : la signature est authentique.

```sortie
python -m attaques.attaque3_graine_faible
```

Avec les $2^{20}$ graines du sujet, l'attaque a réussi en **84 secondes** sur cet ordinateur (436 689 essais). C'est l'option `--bits 20`.

**Conclusion.** L'audit vérifie des calculs, pas la qualité du hasard. La seule parade est une graine impossible à deviner : le projet utilise 32 octets fournis par `os.urandom`.

## Attaque 4 : modifier l'urne après coup

On essaie trois fraudes : modifier un bulletin, supprimer une ligne, échanger deux lignes. Chacune est jouée par un attaquant **naïf** (il change seulement le fichier) et par un attaquant **habile** (il recalcule toutes les empreintes).

@code a4 muet

@code a4 modifier
* election["g"] % election["p"] => Ajoute une voix au choix 0 grâce à l'homomorphisme, sans connaître le vote.

@code a4 supprimer
del lignes[3] => Fait disparaître un bulletin.

@code a4 reordonner
lignes[1], lignes[4] = lignes[4], lignes[1] => Échange deux bulletins.

@code a4 =ALTERATIONS
ALTERATIONS => La liste des fraudes à jouer.

@code a4 recalculer_chaine
ligne["h"] = h.hex() => L'attaquant habile recalcule toutes les empreintes : la chaîne redevient parfaite.

@code a4 jouer
shutil.copytree => On travaille sur une copie de l'élection.
if habile => Selon le type d'attaquant, on refait la chaîne ou non.
return auditer(chemins) => Puis on lance l'audit normal.

@code a4 main
for titre, alterer in ALTERATIONS => Trois fraudes × deux attaquants = six cas.
tous_detectes = tous_detectes and not rapport.succes => L'audit doit échouer à chaque fois.

```sortie
python -m attaques.attaque4_bordereau
```

| Fraude | Ce qui arrête le naïf | Ce qui arrête l'habile |
| Modifier | la chaîne d'empreintes | la **signature** de l'électeur, le produit, l'empreinte dans le PV |
| Supprimer | la chaîne | le **nombre de lignes** et les numéros signés |
| Échanger | la chaîne | les **numéros** signés dans les bulletins |

:::oral À retenir
« La chaîne de hachage seule ne suffit pas, puisqu'elle est publique et que n'importe qui peut la recalculer. Ce qui la rend solide, c'est que sa dernière empreinte est signée dans le procès-verbal, et que chaque bulletin est signé avec son numéro. »
:::

# Les tests

Un test est un petit programme qui vérifie qu'une fonction donne le résultat attendu. Le projet en contient plus de cent, un fichier par bloc. Pour tous les lancer, en parallèle :

```
python lancer_tests.py
```

| Fichier | Ce qui est vérifié |
| `test_bloc1.py` | conversions, Bézout, notre puissance = `pow`, Miller-Rabin (221, 2047, Carmichael), premiers sûrs |
| `test_bloc2.py` | GF(2⁸), S-box, Rcon, FIPS-197, vecteurs AES-GS, CTR, CBC, ECB |
| `test_bloc3.py` | bourrage, vecteurs, déterminisme, avalanche, HMAC |
| `test_bloc4.py` | formules du KDF et du DRBG, changement de graine à $2^{16}$, tirage uniforme |
| `test_bloc5.py` | calculs à la main, somme de 60 votes, bornes de BSGS, preuves fausses refusées |
| `test_bloc6.py` | les 4 racines, aller-retour, enveloppes invalides |
| `test_bloc7.py` | calculs à la main, attaque, valeurs interdites, k différents |
| `test_protocole.py` | création, vote, chaque incident et son motif, trois choix, archive, simulation |
| `test_audit.py` | chaque fichier falsifié, y compris par une autorité malhonnête qui re-signe |
| `test_robustesse.py` | plus de 500 fichiers abîmés ou absurdes : jamais de plantage |
| `test_cli.py` | les commandes du sujet, les codes de retour, **aucune bibliothèque interdite** |
| `test_attaques.py` | chaque attaque donne le résultat annoncé |

@code tests lister
noms = ["test_robustesse => Les trois tests les plus longs sont lancés séparément, pour gagner du temps.

@code tests lancer
resultat = subprocess.run => Chaque groupe s'exécute dans son propre processus Python.

@code tests main
with ThreadPoolExecutor(max_workers=4) => Quatre groupes à la fois.
return 1 if echecs else 0 => Code de retour utilisable par un script.

## Les vecteurs de contrôle

Ces valeurs de référence permettent de vérifier que le code n'a pas changé de comportement. Elles sont recalculées ici :

```exec
cle = bytes(range(16)); clair = bytes.fromhex("00112233445566778899aabbccddeeff")
print("AES-GS(000102...0f, 00112233...ff) =", AES_GS.chiffrer_bloc(AES_GS.sous_cles(cle), clair).hex())
print("AES-GS(0, 0)     =", AES_GS.chiffrer_bloc(AES_GS.sous_cles(bytes(16)), bytes(16)).hex())
print('HASH-GS("")      =', hash_gs(b"").hex())
print('HASH-GS("abc")   =', hash_gs(b"abc").hex())
aes = AES(POLY_AES, sbox_aes, (0, 1, 2, 3))
print("AES officiel (FIPS-197) =", aes.chiffrer_bloc(aes.sous_cles(cle), clair).hex())
```

La dernière ligne est exactement la valeur publiée dans la norme FIPS-197.

# Les réponses aux questions du sujet

## Tests 1 à 7 : où sont-ils expliqués ?

| Test | Question | Réponse | Chapitre |
| 1 | 2·0x80, 3·0x80, 2·0x53, inverse de 2 | 1D, 9D, A6, 8E | Bloc 2 |
| 2 | les 10 constantes Rcon | 01 02 04 08 10 20 40 80 1D 3A | Bloc 2 |
| 3 | 2^55 mod 221 ; 2047 | 128, donc 221 est composé ; 2047 trompe la base 2, pas la base 3 | Bloc 1 |
| 4 | ElGamal avec p = 23 | (16, 4), (9, 9), produit (6, 13), T = 2 | Bloc 5 |
| 5 | BSGS : 2^T = 9 mod 23 | T = 5 | Bloc 5 |
| 6 | DSA avec le même k | (9, 9), (9, 7), puis k = 5 et x = 3 | Bloc 7, attaque 1 |
| 7 | Rabin avec p = 7, q = 11 | c = 15, racines 13, 20, 57, 64 | Bloc 6 |

**Test 3, le détail.** 221 − 1 = 220 = 2² × 55. On calcule 2^55 = 128 modulo 221 : ni 1 ni 220. On élève au carré : 128² = 16384 = 30 modulo 221. Toujours pas 220. Donc 221 est **composé** (en effet, 221 = 13 × 17).

## Test 8 : les cinq questions de réflexion

**(a) Pourquoi un premier sûr ?** Si $p − 1$ a beaucoup de petits diviseurs, le groupe contient de petits sous-groupes. Un attaquant peut y chercher le secret morceau par morceau (algorithme de Pohlig-Hellman) : modulo 2, modulo 3, modulo 5… puis tout recombiner. Avec $p = 2q + 1$, les seuls ordres possibles sont 1, 2, $q$ et $2q$. En travaillant dans le sous-groupe d'ordre $q$, premier et énorme, il n'y a aucun morceau à attaquer. De plus, tout exposant non nul est inversible modulo $q$, ce dont DSA a besoin.

**(b) Pourquoi sortir 8 bits par tour est-il plus faible qu'un seul ?** La sécurité prouvée de Blum-Blum-Shub dit que deviner **un** bit est aussi difficile que factoriser $n$. Cette preuve s'étend à quelques bits, de l'ordre de log₂(log₂ $n$), soit environ 10 bits pour 1024 bits mais seulement de façon asymptotique : pour les tailles réelles, elle ne garantit rien de solide au-delà d'un bit. Sortir 8 bits va 8 fois plus vite, mais donne 8 fois plus d'information sur l'état à chaque tour. Notre analyse 6 montre d'ailleurs un biais très visible au démarrage.

**(c) Pourquoi k est-il critique dans s = (e + x r)/k ?** C'est une équation du premier degré avec deux inconnues, $k$ et $x$. Si on connaît $k$, on en tire immédiatement $x = (s k − e)/r$. Si $k$ sert deux fois, on a deux équations pour deux inconnues. Et même si on ne connaît que quelques bits de $k$ sur de nombreuses signatures, des techniques de réseaux retrouvent $x$. Donc $k$ doit être unique, secret et imprévisible.

**(d) BSGS pour un million de bulletins.** Il faut $m$ = √(10⁶ + 1) arrondi au-dessus, soit **1001** entrées dans la table, et au plus 1001 pas de géant : environ 2000 multiplications au lieu d'un million. En mode production, chaque entrée est un nombre de 128 octets, soit environ 130 ko de nombres. Le temps et la mémoire grandissent comme √N.

**(e) Combien d'empreintes avant une collision sur b bits ?** En moyenne √(π/2 × 2^b), soit 1,25 × 2^(b/2). Pour $b$ = 32 : environ 82 000. Pour $b$ = 128 : environ 2,3 × 10¹⁹.

Vérifions (d) et (e) :

```exec
import math
math.ceil(math.sqrt(10**6 + 1))
round(math.sqrt(math.pi / 2 * 2**32))
```

# Performances

Mesures réelles sur l'ordinateur du projet (Python 3.12), avec la commande `simulate`. Les deux simulations tournaient en même temps ; les durées sont donc plutôt pessimistes.

| Étape | Démo, 1000 électeurs (p de 128 bits) | Production, 25 électeurs (p de 1024 bits) |
| Lignes dans l'urne | 1038 (dont 57 exclues) | 28 (dont 3 exclues) |
| Génération de p et g | 0,03 s | 10,7 s (très variable : de 1 à 15 s environ) |
| Mise en place complète | 9,5 s | 13,1 s |
| Vote et bordereau | 23,1 s, soit 45 bulletins/s | 4,6 s, soit 6 bulletins/s |
| Dépouillement | 16,6 s, soit 62 bulletins/s | 6,4 s, soit 4,3 bulletins/s |
| Archivage | 10,7 s | 5,3 s |
| Audit | 15,7 s, soit 66 bulletins/s | 15,1 s, soit 1,8 bulletin/s |
| Résultat | conforme, audit 19/19 | conforme, audit 19/19 |

**Où passe le temps ?** En mode démo, surtout dans le hachage : chaque bloc de 16 octets demande de recalculer les sous-clés d'AES, en Python pur. En production, surtout dans les exponentiations de 1024 bits, en particulier `est_dans_groupe`, qui en fait une par nombre reçu. Il reste du progrès possible (par exemple tester l'appartenance au groupe avec le symbole de Jacobi), mais le code serait plus difficile à lire.

# Sécurité : ce qui est garanti et ce qui ne l'est pas

Un bon projet connaît ses limites. **Présente-les toi-même à la soutenance** : c'est un signe de maîtrise.

## Les limites à connaître

1. **Un bulletin peut contenir autre chose que 0 ou 1.** Un électeur inscrit pourrait chiffrer 5 et compter pour cinq voix. On le détecte grâce à la somme (total des voix différent du nombre de bulletins), mais **sans savoir qui** a triché ; et une tricherie équilibrée (+5 pour OUI et −4 pour NON) passerait la somme, même si un total négatif ferait échouer BSGS. La vraie solution serait que chaque électeur joigne une preuve que son vote vaut 0 ou 1 (preuve disjonctive de Cramer-Damgård-Schoenmakers).
2. **Empreintes de 128 bits** : une collision coûte $2^{64}$ essais. C'est la taille imposée ; il faudrait 256 bits.
3. **Rabin en production** : $M^2$ est plus petit que $n$ (analyse 5). Il faudrait un bourrage aléatoire.
4. **Premières sorties du DRBG biaisées** dans la version du sujet (analyse 6) : corrigé par l'échauffement.
5. **Coercition** : un électeur peut prouver son vote à quelqu'un en révélant $r$. Aucun vote en ligne simple n'empêche cela.
6. **Autorité et scrutateurs** : si **tous** les scrutateurs s'entendent, ils peuvent déchiffrer un bulletin individuel. L'autorité, elle, pourrait inscrire de faux électeurs : le registre est public, il faut le contrôler.
7. **Ordinateur piégé** : si l'appareil de l'électeur est infecté, la cryptographie n'y peut rien (attaque 3).
8. **Mode démo** : 128 bits se cassent facilement. Il sert seulement aux démonstrations.
9. **Petits effectifs** : si tout le monde vote pareil, le résultat révèle le vote de chacun.

## Vérification de la conformité au sujet

| Exigence | Où |
| Blocs 1 à 7 recodés sans bibliothèque de cryptographie | `blocs/`, contrôlé par `test_cli.py` |
| `pow` seulement après notre propre exponentiation | `puissance_mod`, `test_bloc1.py` |
| Phases 1 à 6 et fichiers de l'annexe A | `verivote/phase1` à `phase6` |
| Commandes de l'annexe B | `__main__.py`, testées par `test_scenario_de_l_annexe_b` |
| Codes de retour, entrées malveillantes | `test_cli.py`, `test_robustesse.py` |
| Simulation d'au moins 20 votants avec incidents | `simulation.py` |
| Modes `--demo` et `--production` avec mesures | `MODES`, `Chrono` |
| Attaques 1 à 4 | `attaques/` |
| Tests de la section 8 | `tests/test_bloc1.py` à `test_bloc7.py` |
| Bonus : preuve de Chaum-Pedersen | bloc 5, phases 4 et 6 |
| Bonus : HMAC-GS et mode authentifié | bloc 3, phase 5 |
| Bonus : déchiffrement AES complet et CBC | bloc 2 |
| Bonus : image PBM en ECB et en CTR | `attaques/bonus_image.py` |
| Bonus : clé répartie entre scrutateurs | phases 1 et 4 |

## Choix d'interprétation à signaler

- **« 320 bits »** dans l'attaque 2 : lu comme 32 bits.
- **Deux fichiers en plus** de l'annexe A : `registre.json` (les électeurs certifiés) et les champs supplémentaires d'`election.json` (scrutateurs, clé d'archive, mode), nécessaires aux bonus.
- **Un chiffré par choix** : la variante « $k$ chiffrés en parallèle » permise par le sujet, y compris pour OUI/NON.
- **Champs `num` et `election` signés** : ils empêchent le rejeu.
- **Fichiers `election.json`, `resultat.json`, `archivage.json`** écrits avec des retours à la ligne pour être lisibles ; ce qui est **signé** est bien la forme canonique (clés triées, séparateurs `,` et `:`). Le bordereau, lui, est écrit directement sous cette forme.

# Préparer la soutenance

## Une démonstration en 6 minutes

Prépare un terminal dans le dossier du projet et lance ces commandes dans l'ordre :

```
python -m verivote setup --question "Pour ou contre ?" --nb-electeurs 5 --dossier data/oral
python -m verivote vote --election data/oral/election.json --cles data/oral/cles/E1.json --choix OUI
python -m verivote vote --election data/oral/election.json --cles data/oral/cles/E2.json --choix NON
python -m verivote vote --election data/oral/election.json --cles data/oral/cles/E1.json --choix NON
python -m verivote tally --election data/oral/election.json
python -m verivote archive --election data/oral/election.json
python gsaudit.py --dossier data/oral
```

Ensuite, ouvre `data/oral/board.jsonl`, change **un seul chiffre**, enregistre, et relance l'audit : il échoue en indiquant la ligne. Termine par `python -m attaques.attaque1_nonce_dsa`, qui est instantanée et facile à expliquer.

:::attention Si une élection existe déjà dans le dossier
`setup` refuse de l'écraser. Ajoute `--ecraser`, ou change le nom du dossier.
:::

## Questions probables et réponses

**Pourquoi mettre le vote en exposant ?** Pour que le produit des chiffrés additionne les votes. Avec l'ElGamal classique, on obtiendrait le produit des votes.

**Comment retrouvez-vous T puisque le logarithme discret est difficile ?** Il est difficile pour un exposant quelconque. Ici T est au plus égal au nombre de bulletins, donc BSGS le trouve en √N étapes.

**Peut-on déchiffrer un bulletin individuel ?** Techniquement oui, si tous les scrutateurs sont complices. C'est la raison du partage de la clé.

**Deux personnes qui votent pareil ont-elles le même bulletin ?** Non, chaque chiffré utilise un aléa r différent.

**Que se passe-t-il si quelqu'un vote deux fois ?** Les deux bulletins restent publiés, seul le dernier valable compte, et l'exclusion est écrite dans le procès-verbal.

**Pourquoi signer en plus de la chaîne de hachage ?** La chaîne est publique : un attaquant peut la recalculer. Il ne peut pas imiter une signature.

**À quoi sert Chaum-Pedersen si l'audit refait les calculs ?** L'auditeur n'a pas la clé secrète : il ne peut pas refaire le déchiffrement. La preuve lui garantit qu'il a été fait correctement.

**Pourquoi p et q égaux à 3 modulo 4 pour Rabin ?** Parce que la racine carrée de c modulo p est alors simplement $c^{(p+1)/4}$.

**Pourquoi quatre racines ?** Deux racines modulo p et deux modulo q, donc 2 × 2 combinaisons. La marque 0xB7 désigne la bonne.

**Pourquoi XOR avec le bloc dans le hachage ?** Sans ce XOR, on pourrait inverser AES et fabriquer des messages à volonté.

**Quelle différence entre hachage, HMAC et signature ?** Le hachage n'a pas de clé : tout le monde le calcule. Le HMAC a une clé partagée : les deux parties peuvent le produire. La signature a une clé privée : une seule personne peut la produire, tout le monde peut la vérifier.

**Pourquoi AES et Rabin ensemble ?** AES est rapide mais il faut transmettre la clé. Rabin transmet la clé mais ne chiffre qu'un petit nombre.

**Comment savez-vous que votre AES est correct ?** Le même code, réglé avec les paramètres officiels, donne le vecteur de la norme FIPS-197.

**Quelle est la partie la plus lente ?** Trouver un premier sûr de 1024 bits, car il faut que q et 2q + 1 soient premiers en même temps.

**Avez-vous utilisé une IA ?** Oui, et c'est autorisé par le sujet à condition de le déclarer. Il faut le dire franchement, et montrer que tu comprends chaque ligne.

## La fiche à connaître par cœur

| Nom | Formule |
| Clé publique | $h = g^x mod p$ |
| Chiffrement | $a = g^r$, $b = g^v h^r$ |
| Somme des votes | $A = ∏a_i$, $B = ∏b_i$, et $B/A^x = g^T$ |
| Clé partagée | $h = h_1 h_2 h_3$, et $A^x = A^{x_1} A^{x_2} A^{x_3}$ |
| Signature | $r = (g^k mod p) mod q$, $s = (e + x r)/k mod q$ |
| Vérification | $g^{e/s} × y^{r/s}$ redonne $r$ |
| Hachage | $H_i = E_{H_{i-1}}(M_i) ⊕ M_i$ |
| Chaîne | $h_i = H(h_{i-1} ‖ bulletin_i)$ |
| CTR | $C_i = M_i ⊕ E_k(nonce ‖ i)$ |
| Rabin | $c = M^2 mod n$, racine : $c^{(p+1)/4} mod p$ |
| DRBG | $s ← s^2 mod n$, on sort 8 bits |
| Chaum-Pedersen | $z = w + c x$ ; on vérifie $g^z = a_1 h^c$ et $A^z = a_2 d^c$ |

# Glossaire

| Mot | Définition simple |
| **Audit** | revérifier toute l'élection à partir des fichiers publics |
| **Bordereau** | l'urne publique : le fichier `board.jsonl` |
| **Bourrage** (*padding*) | octets ajoutés pour atteindre une taille imposée |
| **BSGS** | méthode rapide pour retrouver un petit exposant |
| **Certificat** | signature de l'autorité disant « cette clé appartient à cette personne » |
| **Clé publique / privée** | la publique est connue de tous, la privée reste secrète |
| **Collision** | deux messages différents qui ont la même empreinte |
| **DRBG** | générateur de nombres pseudo-aléatoires |
| **Empreinte** (*hash*) | résumé court et de taille fixe d'un message |
| **Entropie** | mesure de l'imprévisibilité d'un nombre, en bits |
| **Enveloppe** | clé chiffrée avec une clé publique |
| **Groupe** | ensemble de nombres que l'on multiplie entre eux sans en sortir |
| **HMAC** | empreinte calculée avec une clé secrète |
| **Homomorphe** | calculer sur les chiffrés revient à calculer sur les messages |
| **KDF** | fonction qui dérive des clés à partir d'un secret |
| **Logarithme discret** | retrouver $x$ à partir de $g^x$ ; très difficile |
| **Mode opératoire** | façon d'utiliser AES sur un message long (CTR, CBC, ECB) |
| **Nonce** | nombre utilisé une seule fois |
| **Ordre** | nombre d'éléments d'un groupe |
| **Premier sûr** | nombre premier $p$ tel que $(p − 1)/2$ est aussi premier |
| **Procès-verbal (PV)** | le résultat signé : `resultat.json` |
| **Rejeu** | réutiliser un ancien message valable |
| **Scrutateur** | personne qui détient une part de la clé de déchiffrement |
| **S-box** | table de remplacement des octets dans AES |
| **XOR (⊕)** | « ou exclusif », bit à bit ; le faire deux fois annule tout |

# Ressources et déclaration d'usage de l'IA

Le sujet autorise les codes trouvés en ligne et l'IA générative **à condition de l'indiquer dans le rapport**.

- **IA générative.** Le code, les tests et ce document ont été produits avec l'assistant Claude (Anthropic), à partir du sujet du projet. Reprends cette déclaration dans ton rapport, avec ce que tu as toi-même vérifié, modifié ou appris.
- **Normes et articles de référence** (les algorithmes viennent de là) : FIPS-197 (AES), FIPS 186-4 (DSA), RFC 2104 (HMAC), RFC 6979 (nonce déterministe), RFC 5652 (bourrage PKCS#7), T. ElGamal (1985), M. Rabin (1979), Blum, Blum et Shub (1986), Chaum et Pedersen (1992).
- **Logiciels** : Python 3.12, bibliothèque standard uniquement ; Google Chrome ou Edge pour fabriquer ce PDF.

:::attention Ce document n'est pas ton rapport
Le sujet demande un rapport court, rédigé par toi : ressources utilisées, choix d'implémentation, difficultés rencontrées, architecture, aide de la ligne de commande. Tu trouveras la matière ici, mais les difficultés et les choix doivent être racontés avec tes mots.
:::
