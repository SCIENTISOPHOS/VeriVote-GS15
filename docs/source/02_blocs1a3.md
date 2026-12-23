#! Partie B - La bibliothèque de cryptographie | Les 7 blocs du sujet, fonction par fonction

# Bloc 1 : l'arithmétique

Fichier `blocs/bloc1_arithmetique.py`. C'est la fondation : tout le reste appelle ces fonctions.

## L'erreur maison

@code b1 ErreurGS
class ErreurGS(Exception): => On crée notre propre type d'erreur. Quand une fonction reçoit une donnée invalide, elle fait `raise ErreurGS("message clair")`. Le programme principal attrape cette erreur et affiche le message, au lieu de planter.

@code b1 =_alea_premiers
_alea_premiers => Le sujet autorise `random` **uniquement** pour chercher des nombres premiers. On prend `SystemRandom`, qui utilise l'aléa du système d'exploitation : ses tirages ne peuvent pas être devinés, contrairement à `random.random()`.

## Convertir entiers et octets

La cryptographie calcule avec des **nombres**, mais les messages et les fichiers sont des **octets**. Il faut passer de l'un à l'autre. On range l'octet le plus important à gauche (« big-endian »), comme les chiffres d'un nombre.

:::ex Exemple à la main
258 = 1 × 256 + 2, donc 258 s'écrit avec les deux octets `01 02`.
:::

@code b1 taille_octets
return max(1 => `bit_length()` donne le nombre de bits. Ajouter 7 puis diviser par 8 arrondit au-dessus : 9 bits ont besoin de 2 octets. Le `max(1, …)` fait que 0 occupe quand même un octet.

@code b1 entier_vers_octets
if n < 0 => On refuse les nombres négatifs : ils n'ont pas d'écriture en octets ici.
if longueur is None: ... longueur = taille_octets(n) => Si on ne demande pas de longueur précise, on prend la plus petite possible.
if n >= 256 ** longueur => Avec L octets, on écrit les nombres de 0 à $256^L − 1$. Au-delà, on signale l'erreur plutôt que de perdre des chiffres.
octets.append(n % 256) => Le reste de la division par 256 est l'octet le plus à droite.
n = n // 256 => On enlève cet octet et on recommence avec la suite.
octets.reverse() => On a obtenu les octets de droite à gauche : on retourne la liste.

@code b1 octets_vers_entier
n = n * 256 + octet => À chaque octet lu, on décale ce qu'on avait (× 256) et on ajoute le nouvel octet. C'est comme lire « 742 » : 7, puis 7×10+4, puis 74×10+2.

```exec
entier_vers_octets(258)
entier_vers_octets(258, 4)
octets_vers_entier(b"\x01\x02")
```

## Le PGCD

@code b1 pgcd
while b != 0 => Algorithme d'Euclide : le PGCD de (a, b) est aussi celui de (b, reste de a par b).
a, b = b, a % b => On remplace le couple. Les nombres diminuent très vite, donc la boucle est courte même avec des nombres énormes.
return abs(a) => Quand le reste vaut 0, `a` est le PGCD.

:::ex Exemple à la main
pgcd(48, 18) → (18, 12) → (12, 6) → (6, 0) → la réponse est 6.
:::

## Bézout (Euclide étendu)

En plus du PGCD, on veut deux nombres $u$ et $v$ tels que $a × u + b × v = pgcd(a, b)$. Ils servent à calculer des inverses et le théorème des restes chinois (Rabin).

@code b1 bezout
r0, u0, v0 = a, 1, 0 => On écrit `a` comme combinaison de a et b : a = a×1 + b×0.
r1, u1, v1 = b, 0, 1 => De même pour `b` : b = a×0 + b×1.
quotient = r0 // r1 => Même division que dans l'algorithme d'Euclide.
r0, r1 = r1, r0 - quotient * r1 ... v0, v1 = v1, v0 - quotient * v1 => On applique **la même opération** aux trois colonnes r, u et v. Ainsi l'égalité r = a×u + b×v reste vraie à chaque tour : c'est tout le secret de l'algorithme.
if r0 < 0 ... r0, u0, v0 = -r0 => Si on a donné des nombres négatifs, on change tous les signes pour rendre un PGCD positif.
return r0, u0, v0 => Quand le reste est nul, la ligne précédente contient la réponse.

```exec
bezout(7, 11)
7 * (-3) + 11 * 2
```

C'est exactement l'identité 7 × (−3) + 11 × 2 = 1 donnée dans le Test 7 du sujet.

## L'inverse modulo n

@code b1 inverse_mod
g, u, _ = bezout(a % n, n) => On obtient a×u + n×v = g. Le `_` signifie « cette valeur ne m'intéresse pas ».
if g != 1 => Si le PGCD n'est pas 1, aucun inverse n'existe : on le dit clairement.
return u % n => Si g = 1, alors a×u = 1 − n×v, donc a×u = 1 modulo n : `u` est l'inverse. Le `% n` le ramène entre 0 et n−1.

## L'exponentiation rapide

Pour calculer $a^{1000}$, multiplier 1000 fois serait absurde, et impossible pour un exposant de 300 chiffres. L'astuce s'appelle **carré et multiplication** (*square and multiply*).

:::idee L'idée
On écrit l'exposant en binaire. 13 = 8 + 4 + 1, donc $a^{13} = a^8 × a^4 × a^1$. Et les nombres $a, a^2, a^4, a^8$… s'obtiennent en élevant au carré à chaque fois. Un exposant de 1024 bits ne demande qu'environ 1500 multiplications.
:::

@code b1 puissance_mod
if exposant < 0 ... exposant = -exposant => Une puissance négative : $a^{−e}$ est la puissance $e$ de l'inverse de $a$.
resultat = 1 % module => On part de 1. (Le `% module` gère le cas bizarre module = 1, où tout vaut 0.)
if exposant % 2 == 1 => Le bit de droite de l'exposant vaut 1 : cette puissance fait partie du produit.
resultat = (resultat * base) % module => On la multiplie au résultat, en réduisant tout de suite pour garder un petit nombre.
base = (base * base) % module => On prépare la puissance suivante : a, a², a⁴, a⁸…
exposant = exposant // 2 => On passe au bit suivant.

:::ex Test 3 du sujet : 2^55 mod 221
55 = 32 + 16 + 4 + 2 + 1. Modulo 221, les carrés successifs de 2 sont : 2, 4, 16, 35, 120, 35. On multiplie ceux des positions 1, 2, 4, 16 et 32 : 2 × 4 × 16 × 120 × 35, ce qui donne 128.
:::

```exec
[puissance_mod(2, e, 221) for e in (1, 2, 4, 8, 16, 32)]
puissance_mod(2, 55, 221)
```

@code b1 =UTILISER_POW
UTILISER_POW => Le sujet autorise la fonction `pow(a, e, n)` de Python **une fois la nôtre écrite et testée**. `pow` est écrite en C, donc plus rapide. Le test `test_identique_a_pow` compare les deux 200 fois, et `test_sans_pow` fait tourner une élection entière avec notre version.

@code b1 puissance
if UTILISER_POW => C'est la fonction appelée partout ailleurs dans le projet : un seul endroit à changer pour choisir entre les deux.

## Trouver des nombres premiers

@code b1 crible_eratosthene
premier = [True] * limite => On suppose d'abord que tous les nombres sont premiers.
premier[0:2] => Sauf 0 et 1.
for i in range(2, int(limite ** 0.5) + 1) => Inutile de dépasser la racine carrée : un nombre composé a toujours un diviseur plus petit que sa racine.
for multiple in range(i * i, limite, i) => On raye i², i²+i, i²+2i… Les multiples plus petits ont déjà été rayés par un nombre premier plus petit.
return [i for i in range(limite) if premier[i]] => Ce qui n'est pas rayé est premier.

@code b1 =PETITS_PREMIERS,NB_BASES
PETITS_PREMIERS => Tous les premiers jusqu'à 50 000, calculés une fois au démarrage. Ils servent à éliminer rapidement les mauvais candidats.
NB_BASES => Le nombre de bases « codé en dur » demandé par le sujet pour `miller_rabin(n)`.

### Le test de Miller-Rabin

Un crible est impossible pour un nombre de 1024 bits. On utilise un test **probabiliste** : il répond « composé » avec certitude, ou « premier » avec un risque d'erreur infime.

:::idee L'idée
Si $n$ est premier, les seules racines carrées de 1 modulo $n$ sont 1 et −1 (c'est-à-dire $n − 1$). Et $a^{n−1} = 1$ (théorème de Fermat). On écrit $n − 1 = 2^s × d$ et on part de $a^d$, qu'on élève au carré $s$ fois : si $n$ est premier, on doit soit commencer à 1, soit passer par −1. Si ce n'est pas le cas, $n$ est démasqué.
:::

@code b1 miller_rabin
if n < 2 ... return False => Les cas simples : 0 et 1 ne sont pas premiers, 2 et 3 le sont, les nombres pairs non.
if bases is None => Le sujet demande deux usages : avec des bases choisies (pour les tests) ou sans.
for p in PETITS_PREMIERS[:300] => Division par les 300 premiers nombres premiers : élimine tout de suite la plupart des composés.
return n == p => Si p divise n, alors n est premier seulement si n est égal à p.
bases = PETITS_PREMIERS[:12] => Les bases 2, 3, 5… 37 suffisent déjà, c'est prouvé, pour les nombres de moins de 78 bits.
bases.append(_alea_premiers.randrange(2, n - 1)) => On ajoute 8 bases au hasard, pour qu'on ne puisse pas fabriquer un nombre qui nous trompe volontairement.
d, s = n - 1, 0 ... s = s + 1 => On divise n − 1 par 2 tant que c'est possible, pour obtenir n − 1 = 2^s × d avec d impair.
if a % n == 0 => Une base multiple de n ne donne aucune information : on la saute.
x = puissance(a, d, n) => Le point de départ : a^d.
if x == 1 or x == n - 1 => Tout va bien pour cette base, on passe à la suivante.
for _ in range(s - 1) => On élève au carré, au plus s − 1 fois.
if x == n - 1 => On est passé par −1 : comportement normal d'un nombre premier. `break` sort de la boucle.
else: ... return False => Attention, ce `else` appartient au **for** : il s'exécute seulement si aucun `break` n'a eu lieu. On n'est jamais passé par −1, donc n est **composé**, c'est certain.
return True => n a réussi toutes les bases. Chaque base laisse passer un composé avec une probabilité d'au plus 1/4, donc le risque est inférieur à $4^{−20}$, soit un sur mille milliards.

```exec
miller_rabin(221, [2])
miller_rabin(2047, [2])
miller_rabin(2047, [3])
```

Le nombre 2047 = 23 × 89 est composé, mais il **trompe** la base 2 : c'est un « pseudo-premier fort ». La base 3 le démasque. Voilà pourquoi il faut plusieurs bases (Test 3 du sujet).

### Fabriquer un nombre premier

@code b1 generer_premier
p = _alea_premiers.getrandbits(bits) => On tire un nombre au hasard…
p = p | (1 << (bits - 1)) | 1 => …on force le bit de gauche à 1 (pour avoir exactement la bonne taille) et celui de droite à 1 (pour qu'il soit impair).
p = p | 3 => Option : les deux derniers bits à 1 donnent un reste de 3 modulo 4. C'est nécessaire pour Rabin et pour le DRBG.
if miller_rabin(p) => On recommence jusqu'à tomber sur un premier. Vers 512 bits, il faut essayer environ 180 nombres impairs.

### Fabriquer un premier sûr

Ici il faut que $q$ **et** $p = 2q + 1$ soient premiers en même temps. C'est beaucoup plus rare : c'est l'étape la plus longue du projet en mode production.

@code b1 =TAILLE_FENETRE
TAILLE_FENETRE => On examine 65 536 candidats à la fois.

@code b1 generer_premier_sur
q0 = _alea_premiers.getrandbits(bits - 1) => Un point de départ au hasard, d'un bit de moins que p, puisque p vaut environ 2q.
possible = bytearray([1]) * TAILLE_FENETRE => Un tableau de cases : `possible[k]` vaut 1 tant que le candidat q = q0 + 2k n'est pas éliminé.
for s in PETITS_PREMIERS[1:] => Pour chaque petit premier impair s (3, 5, 7…), on va rayer les candidats divisibles par s.
if s * s > q0 => Sécurité pour les tout petits nombres : il ne faut pas rayer q parce qu'il est divisible par lui-même.
moitie = (s + 1) // 2 => L'inverse de 2 modulo s, car 2 × (s+1)/2 = s + 1 = 1 modulo s.
k_q = (-q0 * moitie) % s => On résout q0 + 2k = 0 modulo s : c'est la première case où s divise q.
k_p = (-(2 * q0 + 1) * moitie * moitie) % s => Pareil pour p : on résout 2(q0 + 2k) + 1 = 0 modulo s.
possible[k::s] = bytes(nb) => On met à 0 les cases k, k+s, k+2s… en une seule opération, très rapide.
q = q0 + 2 * k => Pour chaque case qui reste, on reconstruit q et p.
if p.bit_length() != bits => Si p est devenu trop grand, on repart d'un autre q0.
if miller_rabin(q, [2]) and miller_rabin(p, [2]) => Un premier filtre avec une seule base, pour ne pas perdre de temps.
if miller_rabin(q) and miller_rabin(p) => Le test complet, seulement pour les rares nombres qui ont passé le filtre.

:::oral À dire à l'oral
« Un premier sûr est rare, donc on crible d'abord : on élimine d'un coup les candidats dont q ou 2q+1 a un petit diviseur, et on ne lance Miller-Rabin que sur les survivants. On obtient un premier sûr de 1024 bits en quelques secondes. »
:::

# Bloc 2 : AES-GS-128, le chiffrement par blocs

Fichier `blocs/bloc2_aes.py`. AES chiffre **16 octets** à la fois avec une **clé de 16 octets**. Il sert à chiffrer l'archive, et aussi à construire la fonction de hachage du bloc 3.

:::idee L'idée d'AES
On répète 10 fois un mélange simple. Chaque **tournée** : (1) remplace chaque octet par un autre, (2) décale les lignes, (3) mélange les colonnes, (4) ajoute un morceau de clé. Une tournée seule est faible ; dix tournées rendent le résultat imprévisible sans la clé.
:::

AES-GS est l'AES officiel avec **trois modifications imposées par le sujet** :

| | AES officiel | AES-GS (sujet) |
| Polynôme du corps | 0x11B | **0x11D** |
| S-box | inverse puis transformation affine | **rotation(inverse, 1) ⊕ 0x5A** |
| Décalage des lignes 0, 1, 2, 3 | 0, 1, 2, 3 | **1, 2, 3, 0** |

## L'état : un carré de 16 octets

Les 16 octets sont rangés dans un carré 4 × 4, **colonne par colonne**. L'octet numéro $i$ est à la ligne `i % 4` et à la colonne `i // 4` :

| | colonne 0 | colonne 1 | colonne 2 | colonne 3 |
| ligne 0 | 0 | 4 | 8 | 12 |
| ligne 1 | 1 | 5 | 9 | 13 |
| ligne 2 | 2 | 6 | 10 | 14 |
| ligne 3 | 3 | 7 | 11 | 15 |

## Calculer avec des octets : le corps GF(2^8)

AES a besoin d'**additionner et multiplier des octets** en restant toujours entre 0 et 255, et de pouvoir diviser. Les règles :

- additionner = **XOR** ;
- multiplier par 2 = décaler d'un bit à gauche, et si ça dépasse 255, faire XOR avec le polynôme 0x11D ;
- multiplier par autre chose = combiner ces deux opérations.

:::ex Test 1 du sujet, à la main
**2 · 0x80** : 0x80 décalé donne 0x100, trop grand. 0x100 ⊕ 0x11D = **0x1D**.
**3 · 0x80** : 3 = 2 ⊕ 1, donc 0x1D ⊕ 0x80 = **0x9D**.
**2 · 0x53** : 0x53 décalé donne **0xA6**, pas de dépassement.
**Inverse de 2** : 2 · 0x8E = 0x11C ⊕ 0x11D = 1, donc l'inverse de 2 est **0x8E**.
:::

@code b2 =POLY_GS,POLY_AES
POLY_GS => Le polynôme du sujet, $x^8 + x^4 + x^3 + x^2 + 1$ : en binaire 1 0001 1101, soit 0x11D.
POLY_AES => Celui de l'AES officiel, utilisé seulement dans les tests.

@code b2 gf_mult
while b != 0 => On lit `b` bit par bit, de droite à gauche. C'est le même principe que la multiplication posée.
if b & 1 => Si le bit courant vaut 1, on ajoute `a` au résultat (ajouter = XOR).
a = a << 1 => On multiplie `a` par 2.
if a & 0x100 => Le bit numéro 8 est apparu, donc a dépasse 255…
a = a ^ poly => …on réduit avec le polynôme. On retombe sur 8 bits.
b = b >> 1 => Bit suivant.

@code b2 gf_inverse
for _ in range(254) => Dans ce corps, tout octet non nul vérifie $a^{255} = 1$. Donc $a × a^{254} = 1$ : l'inverse est $a^{254}$. Et 0 donne 0, comme le demande le sujet.

@code b2 rotl8
return ((x << n) | (x >> (8 - n))) & 0xFF => Rotation : les bits qui sortent à gauche reviennent à droite. Le `& 0xFF` ne garde que 8 bits.

## La S-box

La S-box est une table de remplacement : chaque octet est échangé contre un autre. C'est la seule étape **non linéaire** d'AES ; sans elle, on pourrait casser le chiffrement avec un simple système d'équations.

@code b2 sbox_gs
return rotl8(gf_inverse(x, POLY_GS), 1) ^ 0x5A => La formule du sujet : inverse, rotation d'un bit, puis XOR avec 0x5A.

@code b2 sbox_aes
b = gf_inverse(x, POLY_AES) => La S-box de l'AES officiel. On ne s'en sert **que dans les tests**.
return b ^ rotl8(b, 1) => Sa formule officielle (norme FIPS-197).

```exec
[hex(sbox_gs(x)) for x in (0, 1, 2)]
[hex(gf_mult(2, 0x80)), hex(gf_mult(3, 0x80)), hex(gf_mult(2, 0x53)), hex(gf_inverse(2))]
```

@code b2 xor_octets
return bytes([a ^ b for a, b in zip(x, y)]) => XOR octet par octet. Comme `zip` s'arrête à la plus courte des deux listes, on peut chiffrer un dernier bloc incomplet en mode CTR.

## La classe AES : préparer les tables

@code b2 AES.__init__
def __init__(self, poly=POLY_GS, sbox=sbox_gs, decalages=(1, 2, 3, 0)) => Les trois modifications du sujet sont des **paramètres**. Par défaut on a AES-GS ; avec les autres valeurs, on retrouve l'AES officiel.
self.SBOX = [sbox(x) for x in range(256)] => On calcule la S-box une fois pour toutes : ensuite, remplacer un octet = lire une case.
if sorted(self.SBOX) != list(range(256)) => On vérifie que c'est bien une permutation (chaque valeur apparaît une seule fois). Sinon, on ne pourrait pas déchiffrer.
self.INV_SBOX => La table inverse : à quelle position se trouve la valeur y ?
self.RCON = [1] ... self.RCON.append => Les 10 constantes de tour : 1, 2, 4, 8… On double à chaque fois dans le corps.
self.DECALAGE => Pour chaque case i, d'où vient l'octet après le décalage ? La ligne `i % 4` ne change pas, la colonne avance de `decalages[ligne]`.
self.INV_DECALAGE => La même table à l'envers, pour déchiffrer.
self.MULT => Les tables de multiplication par 1, 2, 3 (chiffrer) et 9, 11, 13, 14 (déchiffrer). On évite ainsi d'appeler `gf_mult` des milliers de fois.

```exec
bytes(AES_GS.RCON).hex()
```

C'est la réponse du Test 2 : 01 02 04 08 10 20 40 80 **1D 3A** (l'AES officiel finit par 1B 36).

:::oral Comment être sûr que notre AES est juste ?
« Personne ne publie de résultats pour AES-GS. J'ai donc rendu l'AES paramétrable : avec le polynôme, la S-box et les décalages officiels, mon code retrouve exactement le vecteur de test de la norme FIPS-197. La structure est donc correcte, et seuls trois paramètres changent. »
:::

## Le cadencement de clé

À partir de la clé de 16 octets, on fabrique 11 **sous-clés** : une pour le début et une pour chacune des 10 tournées.

@code b2 AES.sous_cles
if len(cle) != 16 => On refuse une clé de mauvaise taille.
mots = [list(cle[i:i + 4]) => La clé est découpée en 4 « mots » de 4 octets.
for i in range(4, 44) => On fabrique 40 mots de plus (11 sous-clés × 4 mots = 44).
mot = mots[i - 1] => Chaque mot dépend du précédent…
mot = mot[1:] + mot[:1] => …mais un mot sur quatre subit un traitement spécial. **RotWord** : le premier octet passe à la fin.
mot = [self.SBOX[octet] => **SubWord** : chaque octet passe dans la S-box.
mot[0] = mot[0] ^ self.RCON => **Rcon** : on ajoute une constante différente à chaque tour, pour que les tours ne se ressemblent pas.
mots.append([a ^ b => Le nouveau mot = le mot situé 4 places avant ⊕ le mot traité.
return [mots[i] + mots[i + 1] => On recolle les mots 4 par 4 pour obtenir les 11 sous-clés.

## Les quatre opérations d'une tournée

@code b2 AES.add_round_key
return [a ^ b => **AddRoundKey** : XOR entre l'état et la sous-clé. C'est la seule étape qui utilise le secret.

@code b2 AES.sub_bytes
return [self.SBOX[octet] => **SubBytes** : chaque octet est remplacé grâce à la S-box.

@code b2 AES.shift_rows
return [etat[i] for i in self.DECALAGE] => **ShiftRows** : la case i reçoit l'ancienne case DECALAGE[i]. Les lignes tournent vers la gauche de 1, 2, 3 et 0 positions.

```exec
etat = AES_GS.shift_rows(list(range(16)))
for ligne in range(4):
    print("ligne", ligne, ":", etat[ligne::4])
```

Compare avec le carré du début de chapitre : la ligne 0 (0, 4, 8, 12) est devenue (4, 8, 12, 0), décalée d'une position.

@code b2 AES.mix_columns
m0, m1, m2, m3 = [self.MULT[c] for c in coefficients] => On récupère les tables de multiplication par 2, 3, 1 et 1.
for i in range(0, 16, 4) => On traite les 4 colonnes l'une après l'autre.
a, b, c, d = etat[i:i + 4] => Les 4 octets de la colonne.
sortie += [m0[a] ^ m1[b] ^ m2[c] ^ m3[d] => Le premier octet devient 2a ⊕ 3b ⊕ c ⊕ d. **MixColumns** fait dépendre chaque octet de toute la colonne.
m3[a] ^ m0[b] => Les lignes suivantes utilisent les mêmes coefficients, décalés d'un cran : la matrice est « circulante ».

## Chiffrer et déchiffrer un bloc

@code b2 AES.chiffrer_bloc
if len(bloc) != 16 => On ne chiffre que des blocs complets.
etat = self.add_round_key(bloc, sous_cles[0]) => Avant la première tournée, on mélange déjà la clé.
for tour in range(1, 10) => 9 tournées complètes…
etat = self.add_round_key(etat, sous_cles[tour]) => …chacune avec sa propre sous-clé.
etat = self.sub_bytes(etat)                                 # tournée 10 => La dixième tournée n'a **pas** de MixColumns, comme dans l'AES officiel : elle n'apporterait aucune sécurité à la fin.

@code b2 AES.dechiffrer_bloc
etat = self.add_round_key(bloc, sous_cles[10]) => On part de la fin et on annule tout dans l'ordre inverse. XOR s'annule lui-même.
for tour in range(9, -1, -1) => Tours 9, 8, …, 0.
etat = [etat[i] for i in self.INV_DECALAGE] => On remet les lignes en place.
etat = [self.INV_SBOX[octet] => On annule la S-box.
if tour != 0 => Pas de MixColumns pour le tour 0, puisque la dixième tournée n'en avait pas.
(14, 11, 13, 9) => Les coefficients de la matrice inverse de (2, 3, 1, 1). Le test `test_mix_columns_inverse` vérifie qu'ils conviennent aussi avec 0x11D.

@code b2 =AES_GS
AES_GS = AES() => Une seule instance pour tout le projet : les tables ne sont calculées qu'une fois.

@code b2 AES@entete
class AES: => Vue d'ensemble de la classe : le commentaire rappelle les deux façons de la créer.

## Les modes : chiffrer plus de 16 octets

### Le mode CTR (obligatoire)

:::idee L'idée
On ne chiffre pas le message ! On chiffre des **compteurs** 0, 1, 2… pour fabriquer une suite d'octets imprévisible, le **flux**. Puis on fait message ⊕ flux. Pour déchiffrer, on refait le même flux et le même XOR.
:::

@code b2 aes_ctr
if len(nonce) != 8 => Le nonce (« number used once ») rend le flux différent à chaque message.
sous_cles = AES_GS.sous_cles(cle) => On prépare les sous-clés une seule fois.
for compteur, debut in enumerate(range(0, len(donnees), 16)) => `debut` avance de 16 en 16, `compteur` de 1 en 1.
flux = AES_GS.chiffrer_bloc(sous_cles, nonce + entier_vers_octets(compteur, 8)) => On chiffre nonce (8 octets) suivi du compteur (8 octets) : la formule exacte du sujet.
sortie.append(xor_octets(donnees[debut:debut + 16], flux)) => On masque le message avec le flux. Si le dernier morceau est court, `xor_octets` s'arrête au bon endroit : **pas besoin de bourrage**.

:::attention Ne jamais réutiliser un nonce avec la même clé
Deux messages chiffrés avec le même flux : c1 ⊕ c2 = m1 ⊕ m2. Le flux disparaît et l'attaquant apprend beaucoup. Dans le projet, chaque archive a sa propre clé et son propre nonce.
:::

### Le bourrage

ECB et CBC exigent des blocs complets : on complète le message.

@code b2 ajouter_bourrage
n = 16 - len(donnees) % 16 => Nombre d'octets manquants, entre 1 et 16.
return donnees + bytes([n]) * n => On ajoute n octets qui valent tous n. S'il en manque 3, on ajoute `03 03 03`. Si rien ne manque, on ajoute quand même 16 octets, sinon on ne saurait pas quoi retirer.

@code b2 retirer_bourrage
n = donnees[-1] if donnees else 0 => Le dernier octet indique combien il faut en retirer.
if not 1 <= n <= 16 => On vérifie que le bourrage est cohérent avant de couper.

### ECB : l'exemple à ne pas suivre

@code b2 aes_ecb
return b"".join([AES_GS.chiffrer_bloc => Chaque bloc est chiffré séparément. Deux blocs identiques donnent deux chiffrés identiques : **les motifs restent visibles** (voir le bonus image).

### CBC (bonus)

@code b2 aes_cbc_chiffrer
precedent, sortie = iv, [] => On commence avec un vecteur initial aléatoire, l'IV.
xor_octets(donnees[i:i + 16], precedent) => Avant de chiffrer un bloc, on le mélange avec le bloc chiffré **précédent**. Deux blocs identiques donnent donc des résultats différents.

@code b2 aes_cbc_dechiffrer
if len(iv) != 16 or len(chiffre) == 0 => Contrôle des tailles.
sortie.append(xor_octets(AES_GS.dechiffrer_bloc(sous_cles, bloc), precedent)) => On déchiffre le bloc puis on enlève le mélange.
return retirer_bourrage => Enfin on retire le bourrage.

## Bonus : l'image chiffrée en ECB et en CTR

Fichier `attaques/bonus_image.py`. On dessine une image noir et blanc au format PBM, on la chiffre de deux façons, et on regarde le résultat comme une image.

@images

En ECB, on reconnaît encore l'enveloppe et la coche. En CTR, il n'y a que du bruit. **AES est pourtant le même dans les deux cas** : c'est le mode qui change tout.

@code img dessiner
for y in range(COTE) => On décide pixel par pixel s'il est noir ou blanc.
cadre = 16 <= x < 176 => Un grand rectangle…
interieur = 24 <= x < 168 => …dont on enlève l'intérieur : il reste le contour de l'enveloppe.
coche = => Deux segments en diagonale forment la coche.
return "".join(pixels).encode("ascii") => Un caractère '0' ou '1' par pixel, soit un octet. Un bloc AES couvre donc 16 pixels.

@code img ecrire_pbm
octet % 2 == 1 => Un octet chiffré n'est plus '0' ou '1'. On affiche son bit de poids faible.
"P1\n%d %d\n%s\n" => L'en-tête du format PBM : P1, puis largeur et hauteur. L'en-tête n'est pas chiffré, sinon l'image ne s'ouvrirait pas.

@code img blocs_distincts
return len({ => Un ensemble `{…}` ne garde qu'un exemplaire de chaque bloc : on compte les blocs différents.

@code img main
versions = {"1_originale": clair => On prépare l'image d'origine et ses deux versions chiffrées avec la même clé.
print("   %-36s %4d blocs différents" => La preuve chiffrée : ECB garde exactement le même nombre de blocs différents que l'original.

```sortie
python -m attaques.bonus_image --sortie {data}/image
```

# Bloc 3 : HASH-GS-128, l'empreinte

Fichier `blocs/bloc3_hachage.py`. Une **fonction de hachage** transforme un message de n'importe quelle taille en une empreinte de 16 octets. C'est comme une empreinte digitale : courte, mais propre à chaque message.

Dans le projet, elle sert partout : chaîner le bordereau, signer (on signe l'empreinte), dériver des clés, vérifier l'archive.

:::idee L'idée (construction Matyas-Meyer-Oseas)
On découpe le message en blocs de 16 octets. On part d'une valeur fixe `h`. Pour chaque bloc $M$ : on chiffre $M$ avec AES en utilisant `h` **comme clé**, puis on fait XOR avec $M$. Le résultat devient le nouveau `h`.
:::

$$ H_i = E_{H_{i-1}}(M_i) ⊕ M_i

@code b3 =IV_HASH
IV_HASH => La valeur de départ imposée par le sujet. Ce texte fait exactement 16 octets.

## Le bourrage

@code b3 bourrage_md
nb_zeros = (-(longueur + 1 + 8)) % 16 => On ajoute 1 octet (0x80) et 8 octets (la longueur). Cette formule donne le nombre de zéros pour que le total soit un multiple de 16.
return b"\x80" + bytes(nb_zeros) => 0x80 marque la fin du message. La longueur en bits à la fin empêche de confondre « abc » avec « abc suivi de zéros ».

:::ex Exemple à la main
"abc" fait 3 octets. 3 + 1 + 8 = 12, il manque 4 octets : `61 62 63` `80` `00 00 00 00` `00 … 18` (0x18 = 24 bits).
:::

```exec
bourrage_md(3).hex()
```

## Le hachage

@code b3 hash_gs
donnees = message + bourrage_md(len(message)) => On complète le message.
h = IV_HASH => Valeur de départ.
AES_GS.sous_cles(h) => `h` sert de clé AES pour ce bloc.
h = xor_octets(chiffre, bloc) => Le XOR avec le bloc est essentiel : sans lui, quelqu'un pourrait **déchiffrer** AES et remonter en arrière.

```exec
hash_gs(b"abc").hex()
hash_gs(b"abd").hex()
```

Une seule lettre change, et toute l'empreinte est différente : c'est **l'effet avalanche**. Notre test mesure qu'en moyenne 64 bits sur 128 changent, la valeur idéale.

:::attention Une empreinte de 128 bits est courte
Trouver deux messages de même empreinte demande environ $2^{64}$ essais (paradoxe des anniversaires, attaque 2). C'est pour cela que les fonctions modernes produisent 256 bits. Ici la taille est imposée par le sujet.
:::

## HMAC-GS (bonus) : une empreinte avec clé

N'importe qui peut calculer une empreinte. Un **HMAC** ajoute une clé secrète : seul celui qui la connaît peut produire ou vérifier le code. Il protège l'archive contre les modifications.

@code b3 hmac_gs
if len(cle) > 16 => Une clé trop longue est d'abord hachée.
cle = cle + bytes(16 - len(cle)) => Une clé trop courte est complétée par des zéros.
cle_interne = ... cle_externe => On fabrique deux clés différentes à partir d'une seule, avec les constantes standard 0x36 et 0x5C.
return hash_gs(cle_externe + hash_gs(cle_interne + message)) => Double hachage : cela bloque l'« attaque par extension de longueur », possible avec un simple H(clé + message).

@code b3 egalite_sure
difference = difference | (a ^ b) => On parcourt **toujours** toute la chaîne. Un `==` ordinaire s'arrête à la première différence, et le temps de réponse renseignerait un attaquant sur le nombre d'octets corrects.
