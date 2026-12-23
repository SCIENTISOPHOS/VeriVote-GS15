#! Partie A - Comprendre le projet | Aucun code ici : de quoi s'agit-il, comment se déroule une élection, quelles maths faut-il connaître ?

# Le projet expliqué simplement

## Le problème à résoudre

On veut organiser un vote par ordinateur. Dans un vote papier, deux choses rassurent tout le monde :

- **l'isoloir et l'enveloppe** : personne ne sait ce que tu as voté (le **secret**) ;
- **l'urne transparente et le dépouillement public** : chacun peut vérifier que le compte est bon (la **vérifiabilité**).

Sur un ordinateur, ces deux exigences semblent se contredire. Si on publie les bulletins, le secret disparaît. Si on les cache, il faut croire l'organisateur sur parole. Le projet VeriVote-GS15 montre comment avoir **les deux à la fois** grâce à la cryptographie.

:::idee L'idée centrale : additionner sans ouvrir les enveloppes
Imagine des enveloppes magiques : quand on en empile plusieurs, elles fusionnent en une seule enveloppe qui contient la **somme** des votes. On ouvre uniquement l'enveloppe finale. On connaît le total, mais on n'a jamais ouvert une enveloppe individuelle.

Le chiffrement **ElGamal** (bloc 5) se comporte exactement ainsi : *multiplier* des bulletins chiffrés *additionne* les votes qu'ils contiennent. On dit qu'il est **homomorphe**.
:::

## Ce que le système garantit, et comment

| Ce qu'on veut | La crainte | La solution | Outil |
| Secret du vote | quelqu'un lit mon bulletin | le bulletin est chiffré et n'est jamais déchiffré seul | ElGamal (bloc 5) |
| Authenticité | quelqu'un vote à ma place | chaque électeur signe son bulletin | DSA (bloc 7) |
| Intégrité de l'urne | on modifie ou on retire un bulletin | les bulletins sont enchaînés par des empreintes | hachage (bloc 3) |
| Dépouillement honnête | on annonce un faux total | chacun peut refaire le calcul ; les scrutateurs prouvent leur déchiffrement | Chaum-Pedersen (bloc 5) |
| Archive confidentielle | on lit l'archive sans autorisation | elle est chiffrée, et sa clé est elle-même enveloppée | AES (bloc 2) et Rabin (bloc 6) |
| Bon aléa | on devine les nombres secrets | un générateur bien ensemencé | DRBG (bloc 4) |

Tout cela repose sur des calculs avec de très grands nombres (bloc 1). Le sujet interdit les bibliothèques de cryptographie : **chaque outil est donc écrit à la main**.

## Les acteurs

| Acteur | Ce qu'il fait | Son secret |
| L'**autorité** | crée l'élection, certifie les électeurs, signe le résultat | sa clé de signature |
| Les **électeurs** | chiffrent et signent leur bulletin | leur clé de signature |
| Les **scrutateurs** (3 par défaut) | déchiffrent *ensemble* le total | chacun une part de la clé |
| Le **détenteur de l'archive** | peut rouvrir l'archive plus tard | la clé Rabin ($p$ et $q$) |
| L'**observateur** | vérifie tout avec la commande `audit` | aucun ! |

:::attention Pourquoi plusieurs scrutateurs ?
Si une seule personne avait la clé de déchiffrement, elle pourrait ouvrir n'importe quel bulletin. Ici la clé est découpée : **il faut les trois scrutateurs réunis** pour déchiffrer quoi que ce soit. C'est un des bonus du sujet.
:::

## Les six phases d'une élection

<figure><svg viewBox="0 0 760 210" width="100%">
<defs><marker id="f" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#3d6fc4"/></marker></defs>
<g font-size="12.5" text-anchor="middle">
<g fill="#eef3fb" stroke="#12306b"><rect x="5" y="20" width="112" height="74" rx="7"/><rect x="132" y="20" width="112" height="74" rx="7"/><rect x="259" y="20" width="112" height="74" rx="7"/><rect x="386" y="20" width="112" height="74" rx="7"/><rect x="513" y="20" width="112" height="74" rx="7"/><rect x="640" y="20" width="112" height="74" rx="7"/></g>
<g fill="#12306b" font-weight="bold"><text x="61" y="43">1. Création</text><text x="188" y="43">2. Vote</text><text x="315" y="43">3. Bordereau</text><text x="442" y="43">4. Dépouillement</text><text x="569" y="43">5. Archivage</text><text x="696" y="43">6. Audit</text></g>
<g fill="#4a5468" font-size="10.5"><text x="61" y="63">paramètres,</text><text x="61" y="78">clés, registre</text><text x="188" y="63">chiffrer,</text><text x="188" y="78">signer</text><text x="315" y="63">ajouter à la</text><text x="315" y="78">chaîne publique</text><text x="442" y="63">multiplier,</text><text x="442" y="78">déchiffrer le total</text><text x="569" y="63">chiffrer</text><text x="569" y="78">l'ensemble</text><text x="696" y="63">tout refaire</text><text x="696" y="78">et comparer</text></g>
<g stroke="#3d6fc4" stroke-width="2" marker-end="url(#f)"><path d="M117,57 H131"/><path d="M244,57 H258"/><path d="M371,57 H385"/><path d="M498,57 H512"/><path d="M625,57 H639"/></g>
<g font-family="Consolas" font-size="10" fill="#6a3fb5"><text x="61" y="122">election.json</text><text x="61" y="137">registre.json</text><text x="315" y="122">board.jsonl</text><text x="442" y="122">resultat.json</text><text x="569" y="122">archive.bin</text><text x="569" y="137">archivage.json</text></g>
<text x="696" y="122" font-size="11" fill="#1e8449" font-weight="bold">OK / ÉCHEC</text>
<text x="380" y="180" font-size="11.5" fill="#4a5468">En violet : le fichier public produit par chaque phase. L'audit les lit tous.</text>
</g></svg><figcaption>Le déroulement d'une élection. Dans le code, il y a un fichier Python par phase.</figcaption></figure>

:::oral La phrase d'accroche
« Nos bulletins sont chiffrés avec ElGamal, qui est homomorphe : le produit des bulletins est un chiffré de la somme des votes. On ne déchiffre donc que le total, jamais un bulletin. La clé est partagée entre trois scrutateurs qui prouvent leur calcul. Tout est public et enchaîné par hachage, si bien que n'importe quel observateur peut tout revérifier avec la commande audit. »
:::

# Une élection complète avec de petits nombres

Avant de lire le code, faisons une élection **à la main**, avec les nombres du sujet : $p = 23$, $q = 11$, $g = 2$. Le vrai programme fait exactement les mêmes opérations avec des nombres de 128 bits (mode démo) ou de 1024 bits (mode production).

« mod 23 » veut dire « reste de la division par 23 ». Par exemple 32 mod 23 = 9.

## La clé de l'élection

Le secret est $x = 3$. La clé publique est $h = g^x = 2^3 = 8$. Tout le monde connaît 8 ; retrouver 3 à partir de 8 est facile ici, mais **impossible en pratique** avec de grands nombres : c'est le *problème du logarithme discret*.

## Trois personnes votent

Un vote vaut 1 (OUI) ou 0 (NON). Pour chiffrer $v$, l'électeur tire un nombre au hasard $r$ et publie **deux** nombres :

$$ a = g^r mod p        b = g^v × h^r mod p

| Électeur | Vote v | Hasard r | a = 2^r mod 23 | b = 2^v × 8^r mod 23 |
| Alice | 1 (OUI) | 4 | 16 | 4 |
| Bob | 0 (NON) | 7 | 13 | 12 |
| Chloé | 1 (OUI) | 5 | 9 | 9 |

Vérifions que le tableau est juste, en appelant la vraie fonction du projet :

```exec
dom = Domaine(p=23, q=11, g=2)
x, h = 3, 8
alice = elgamal_chiffrer(dom, h, 1, 4)
bob   = elgamal_chiffrer(dom, h, 0, 7)
chloe = elgamal_chiffrer(dom, h, 1, 5)
print("Alice", alice, "  Bob", bob, "  Chloé", chloe)
```

:::idee À quoi sert le hasard r ?
Alice et Chloé ont voté la même chose, mais leurs bulletins sont **différents** : (16, 4) et (9, 9). Sans $r$, tous les OUI seraient identiques et on les reconnaîtrait d'un coup d'œil.
:::

## On multiplie tous les bulletins

On multiplie les $a$ entre eux et les $b$ entre eux, toujours modulo 23 :

$$ A = 16 × 13 × 9 mod 23 = 9        B = 4 × 12 × 9 mod 23 = 18

Pourquoi est-ce utile ? Parce que multiplier des puissances **additionne les exposants** :

$$ B = g^{1+0+1} × h^{4+7+5} = g^{2} × h^{16}

L'exposant de $g$ est devenu 1 + 0 + 1 = **le nombre de OUI**. On ne l'a pas encore lu : il est toujours masqué par $h^{16}$.

## On enlève le masque

Celui qui connaît $x$ peut recalculer le masque, car $A^x = g^{16 × 3} = h^{16}$. Il divise $B$ par ce masque :

$$ B / A^x = g^{2} = 4

## On lit le total

On cherche quel exposant $T$ donne $2^T = 4$. Comme on sait que $T$ est au plus 3 (il y a 3 bulletins), il suffit d'essayer : $T = 2$. **Deux OUI**, et nous n'avons ouvert aucun bulletin.

```exec
A, B = elgamal_produit(dom, [alice, bob, chloe])
print("Produit des bulletins :", (A, B))
g_T = elgamal_dechiffrer(dom, x, A, B)
print("g^T =", g_T, " donc T =", bsgs(dom, g_T, 3))
```

:::oral À retenir
Le vote est placé **dans l'exposant** de $g$. C'est pour cela que multiplier les bulletins additionne les votes, et c'est aussi pour cela qu'il faut, à la fin, un petit calcul de logarithme (bsgs) pour lire le total.
:::

## Et le reste du projet ?

Tout ce qui s'ajoute autour empêche de tricher :

- Alice **signe** son bulletin : Bob ne peut pas voter à sa place.
- Les bulletins sont écrits dans un fichier où chaque ligne contient l'**empreinte** de la précédente : retirer une ligne casse la chaîne.
- Le secret $x$ est en réalité découpé : $x = x_1 + x_2 + x_3$, un morceau par scrutateur.
- Chaque scrutateur publie une **preuve** qu'il a bien utilisé son vrai morceau.

# Les maths et le Python à connaître

Ce chapitre rassemble tout ce dont tu as besoin pour lire le code. Rien n'est compliqué ; il faut juste être à l'aise avec ces quelques idées.

## Calculer « modulo n »

$a mod n$ est le reste de la division de $a$ par $n$ : un nombre entre 0 et $n − 1$. C'est l'arithmétique d'une horloge : 15 h, c'est 3 h modulo 12. On peut réduire à chaque étape sans changer le résultat, ce qui évite de manipuler des nombres gigantesques.

```exec
15 % 12
(16 * 13 * 9) % 23
((16 * 13) % 23 * 9) % 23
```

## Diviser modulo n : l'inverse

« Diviser par 3 modulo 11 », c'est multiplier par le nombre $u$ tel que $3 × u = 1$ modulo 11. Ici $u = 4$, car 12 mod 11 = 1. Ce nombre s'appelle **l'inverse** de 3. Il existe seulement si le nombre et $n$ n'ont aucun diviseur commun. On le calcule avec l'algorithme d'Euclide étendu (`bezout`).

## Groupe, générateur, ordre

Regarde les puissances de 2 modulo 23 :

```exec
[pow(2, i, 23) for i in range(12)]
```

Après 11 valeurs, on retombe sur 1 et tout recommence. On dit que 2 **engendre** un groupe d'**ordre** 11. Conséquence pratique, utilisée partout : **les exposants se calculent modulo q** (ici 11), alors que les nombres se calculent modulo $p$ (ici 23).

:::attention Ne pas confondre p et q
Les éléments du groupe ($g$, $h$, $a$, $b$, $y$…) vivent modulo $p$. Les exposants ($x$, $r$, $k$, $e$, $s$…) vivent modulo $q$. Dans le code, regarde toujours si on écrit `% dom.p` ou `% dom.q`.
:::

## Le logarithme discret : facile dans un sens, impossible dans l'autre

Calculer $g^x mod p$ est rapide, même avec un nombre $x$ de 300 chiffres. Faire l'inverse, c'est-à-dire retrouver $x$ à partir de $g^x$, est hors de portée pour un grand $p$. **ElGamal et DSA reposent sur cette difficulté.** Exception voulue : si on sait que $x$ est petit (un nombre de voix), on peut le retrouver ; c'est le travail de `bsgs`.

## Nombres premiers et « premiers sûrs »

Un nombre premier $p$ est dit **sûr** quand $(p − 1)/2$ est aussi premier. On le note $q$, donc $p = 2q + 1$. Exemple : 23 = 2 × 11 + 1. L'avantage : le groupe engendré par $g$ a un nombre premier d'éléments, donc il ne contient aucun petit sous-groupe qu'un attaquant pourrait exploiter.

## Octets, hexadécimal et XOR

Un **octet** est un nombre de 0 à 255. On l'écrit souvent avec deux chiffres **hexadécimaux** : `0x5A` = 5 × 16 + 10 = 90. Le **XOR** (noté ⊕, `^` en Python) compare deux octets bit à bit : 1 si les bits diffèrent, 0 sinon. Propriété essentielle : le faire deux fois annule tout.

```exec
hex(0b01011010)
0b1100 ^ 0b1010 == 0b0110
(77 ^ 200) ^ 200
```

## Les notations Python utilisées dans le projet

| Notation | Signification |
| `a % n` et `a // n` | reste et quotient entier de la division |
| `a ^ b` | XOR (attention : **pas** une puissance !) |
| `pow(a, e, n)` | $a^e mod n$, calculé rapidement |
| `x << 1`, `x >> 1` | décaler les bits : multiplier ou diviser par 2 |
| `x & 0xFF` | ne garder que les 8 bits de droite |
| `b"abc"`, `bytes([1, 2])` | des octets |
| `t[2:5]`, `t[-16:]` | les éléments 2, 3, 4 ; les 16 derniers |
| `[f(x) for x in liste]` | la liste des f(x) |
| `for a, b in zip(u, v)` | parcourt deux listes en même temps |
| `"%d voix" % n` | insère la valeur de n dans le texte |
| `raise Erreur("...")` | arrête la fonction et signale une erreur |
| `try: ... except E:` | essaie, et réagit si l'erreur E se produit |
| `with ... :` | ouvre quelque chose et le referme automatiquement |
| `class` et `self` | un objet qui garde des données (`self.x`) entre les appels |

# Comment le code est organisé

## Les fichiers

| Fichier | Rôle |
| `blocs/bloc1_arithmetique.py` | conversions, pgcd, inverse, puissance, nombres premiers |
| `blocs/bloc2_aes.py` | chiffrement AES-GS et ses modes CTR, CBC, ECB |
| `blocs/bloc3_hachage.py` | empreinte HASH-GS et HMAC-GS |
| `blocs/bloc4_alea.py` | dérivation de clé (KDF) et générateur d'aléa (DRBG) |
| `blocs/bloc5_elgamal.py` | chiffrement des votes, BSGS, preuve de déchiffrement |
| `blocs/bloc6_rabin.py` | enveloppe pour la clé de l'archive |
| `blocs/bloc7_dsa.py` | signature |
| `libgs15.py` | rassemble les 7 blocs : c'est lui que les autres fichiers importent |
| `verivote/formats.py` | outils communs : JSON, vérification des données, chronomètre |
| `verivote/phase1_...` à `phase6_...` | une phase de l'élection par fichier |
| `verivote/simulation.py` | une élection automatique avec des tricheurs |
| `verivote/__main__.py` | les commandes que l'on tape dans le terminal |
| `gsaudit.py` | raccourci vers la commande `audit` |
| `attaques/` | les attaques 1 à 4 du sujet, deux analyses, le bonus image |
| `tests/` | les tests automatiques, un fichier par bloc |
| `data/` | les fichiers d'une élection (créés par le programme) |

## Qui utilise quoi ?

<figure><svg viewBox="0 0 760 330" width="100%">
<g font-size="12" text-anchor="middle">
<rect x="230" y="5" width="300" height="34" rx="6" fill="#12306b"/><text x="380" y="27" fill="#fff" font-weight="bold">__main__.py : les commandes</text>
<g fill="#eef3fb" stroke="#12306b"><rect x="10" y="68" width="115" height="42" rx="6"/><rect x="135" y="68" width="115" height="42" rx="6"/><rect x="260" y="68" width="115" height="42" rx="6"/><rect x="385" y="68" width="115" height="42" rx="6"/><rect x="510" y="68" width="115" height="42" rx="6"/><rect x="635" y="68" width="115" height="42" rx="6"/></g>
<g fill="#12306b" font-size="11"><text x="67" y="93">phase1_creation</text><text x="192" y="93">phase2_vote</text><text x="317" y="93">phase3_bordereau</text><text x="442" y="93">phase4_dépouil.</text><text x="567" y="93">phase5_archivage</text><text x="692" y="93">phase6_audit</text></g>
<rect x="10" y="136" width="740" height="30" rx="6" fill="#f4effb" stroke="#6a3fb5"/><text x="380" y="156" fill="#6a3fb5">formats.py : lire, écrire, vérifier, signer du JSON</text>
<rect x="10" y="186" width="740" height="28" rx="6" fill="#12306b"/><text x="380" y="205" fill="#fff" font-weight="bold">libgs15.py : la bibliothèque</text>
<g fill="#edf8f1" stroke="#1e8449"><rect x="385" y="226" width="115" height="34" rx="6"/><rect x="510" y="226" width="115" height="34" rx="6"/><rect x="635" y="226" width="115" height="34" rx="6"/><rect x="260" y="226" width="115" height="34" rx="6"/><rect x="135" y="226" width="115" height="34" rx="6"/><rect x="10" y="226" width="115" height="34" rx="6"/></g>
<g fill="#1e8449" font-size="11"><text x="67" y="247">2. AES</text><text x="192" y="247">3. Hachage</text><text x="317" y="247">4. KDF, DRBG</text><text x="442" y="247">5. ElGamal</text><text x="567" y="247">6. Rabin</text><text x="692" y="247">7. DSA</text></g>
<rect x="10" y="272" width="740" height="30" rx="6" fill="#d8efe0" stroke="#1e8449"/><text x="380" y="292" fill="#145a32">1. Arithmétique : grands entiers et nombres premiers</text>
<text x="380" y="323" font-size="11" fill="#4a5468">Chaque étage n'utilise que ce qui se trouve en dessous de lui.</text>
</g></svg></figure>

Il y a aussi un ordre entre les blocs : le hachage (3) utilise AES (2) ; le KDF et le DRBG (4) utilisent le hachage ; DSA (7) utilise le hachage, le KDF et le domaine d'ElGamal (5).

## Essayer soi-même

Depuis le dossier du projet, ces commandes déroulent toute une élection. Elles ont été exécutées pour fabriquer ce document : tu vois leurs vrais affichages.

```sortie
python -m verivote setup --question "Approuvez-vous le projet ?" --nb-electeurs 4 --dossier {data}
```

```sortie
python -m verivote vote --election {data}/election.json --cles {data}/cles/E1.json --choix OUI
```

```sortie
python -m verivote vote --election {data}/election.json --cles {data}/cles/E2.json --choix NON
```

```sortie
python -m verivote vote --election {data}/election.json --cles {data}/cles/E3.json --choix OUI
```

E1 change d'avis et vote une seconde fois. Seul son dernier bulletin comptera :

```sortie
python -m verivote vote --election {data}/election.json --cles {data}/cles/E1.json --choix NON
```

```sortie
python -m verivote tally --election {data}/election.json --board {data}/board.jsonl
```

```sortie
python -m verivote archive --election {data}/election.json
```

```sortie
python gsaudit.py --dossier {data} --cle-archive {data}/secrets/archive_rabin.json
```
