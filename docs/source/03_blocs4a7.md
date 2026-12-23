# Bloc 4 : fabriquer des clés et de l'aléa

Fichier `blocs/bloc4_alea.py`. Deux outils différents, à ne pas confondre :

| Outil | Question à laquelle il répond | Résultat |
| **KDF** | « J'ai un secret, je veux une clé de telle taille. » | toujours le même pour le même secret |
| **DRBG** | « J'ai besoin de nombres au hasard. » | une longue suite imprévisible |

## KDF-GS : dériver une clé

@code b4 kdf_gs
while len(sortie) < longueur => Un hachage ne donne que 16 octets. On en enchaîne autant qu'il faut.
sortie = sortie + hash_gs(graine + entier_vers_octets(i, 4)) => On hache la graine suivie d'un numéro sur 4 octets (32 bits) : H(graine‖0), H(graine‖1)… Chaque morceau est différent grâce au numéro.
return sortie[:longueur] => On coupe à la taille demandée.

```exec
kdf_gs(b"mon secret", 20).hex()
hash_gs(b"mon secret" + bytes([0, 0, 0, 0])).hex()
```

Les 16 premiers octets sont bien H(graine‖0).

## Le module de Blum

@code b4 generer_blum
p = generer_premier(bits // 2, congru_3_mod_4=True) => Deux nombres premiers qui valent 3 modulo 4, chacun de la moitié de la taille demandée.
while q == p => Cas presque impossible, mais p et q doivent être différents.
return p * q, p, q => Le produit $n$ s'appelle un **entier de Blum**. On le publie ; $p$ et $q$ restent secrets. Sert au DRBG et à Rabin.

## DRBG-GS : le générateur d'aléa

:::idee L'idée (Blum-Blum-Shub modifié)
On part d'un nombre secret $s$, la **graine**. À chaque étape : on l'élève au carré modulo $n$, et on sort ses 8 derniers bits. Revenir en arrière demanderait de calculer des racines carrées modulo $n$, ce qui est aussi difficile que de factoriser $n$.
:::

$$ s_0 = H(nonce) mod n        s_{i+1} = s_i^2 mod n        sortie = s_{i+1} mod 256

@code b4 =PERIODE_GRAINE
PERIODE_GRAINE => Le sujet impose de changer de graine toutes les 2^16 = 65 536 sorties.

@code b4 DRBG@entete
class DRBG: => Le paramètre `echauffement` est notre ajout. Avec 0, on suit exactement le sujet ; l'application utilise 16 (explication plus bas).

@code b4 DRBG.__init__
self.nb_sorties = 0 => Le compteur d'appels demandé par le sujet, pour garder une trace.
self.changer_graine(nonce) => On installe la première graine.

@code b4 DRBG.changer_graine
nonce = os.urandom(32) => Sans nonce fourni, on demande 32 octets au système d'exploitation : une graine impossible à deviner.
self.etat = octets_vers_entier(hash_gs(nonce)) % self.n => s0 = H(nonce) mod n, comme dans le sujet.
while self.etat < 2 or pgcd(self.etat, self.n) != 1 => 0 et 1 resteraient bloqués pour toujours (0² = 0, 1² = 1). On change alors légèrement le nonce.
for _ in range(self.echauffement) => On avance de quelques tours sans rien sortir.

@code b4 DRBG.octet
if self.depuis_graine == PERIODE_GRAINE => Toutes les 65 536 sorties, nouvelle graine.
self.etat = self.etat * self.etat % self.n => Le carré modulo n.
self.nb_sorties += 1 => On tient les compteurs à jour.
return self.etat % 256 => Les 8 bits de poids faible.

@code b4 DRBG.octets
return bytes([self.octet() for _ in range(longueur)]) => Plusieurs octets d'affilée.

@code b4 DRBG.entier
etendue = maxi - mini + 1 => Combien de valeurs possibles ?
bits_en_trop = 8 * nb_octets - etendue.bit_length() => On tire des octets entiers, puis on jette les bits inutiles.
if tirage < etendue => Si le tirage est trop grand, on le **rejette** et on recommence.
return mini + tirage => On décale pour tomber dans l'intervalle.

:::attention Pourquoi ne pas écrire simplement « tirage % etendue » ?
Tirons un nombre de 0 à 255 et prenons-le modulo 100 : les valeurs 0 à 55 sortent trois fois sur 256, les valeurs 56 à 99 seulement deux fois. Le résultat est **biaisé**. En rejetant les tirages trop grands, toutes les valeurs ont exactement la même chance.
:::

## Pourquoi un « échauffement » ?

En testant le générateur, on découvre une faiblesse dans la construction du sujet. Le hachage ne donne que 128 bits, donc $s_0$ est petit par rapport à un module de 1024 bits. Les premiers carrés sont plus petits que $n$ : le « modulo $n$ » ne fait rien. Et les 8 derniers bits d'un carré ordinaire prennent très peu de valeurs. On le mesure avec `analyse6_drbg.py` :

@code a6 mesurer
compteurs = [Counter() for _ in range(nb_sorties)] => Un compteur de valeurs pour la 1re sortie, un pour la 2e, etc.
DRBG(n, os.urandom(8), echauffement).octets(nb_sorties) => Pour chaque graine aléatoire, on regarde les premières sorties.
return [(len(c), c.most_common(1)[0][1] / essais) => Le nombre de valeurs différentes vues, et la fréquence de la plus courante.

@code a6 main
for echauffement in (0, 16) => On compare la version du sujet et notre version.

```sortie
python -m attaques.analyse6_drbg
```

La troisième sortie vaut la même chose **une fois sur deux** ! Après 16 tours perdus, le défaut a disparu. C'est un bon exemple d'analyse à présenter en soutenance.

# Bloc 5 : ElGamal, le cœur du vote

Fichier `blocs/bloc5_elgamal.py`. Relis d'abord le chapitre 2 (l'élection à la main) : ce bloc fait exactement les mêmes calculs.

## Le domaine (p, q, g)

@code b5 =Domaine
Domaine = namedtuple => Un petit objet à trois champs : on écrit `dom.p`, `dom.q`, `dom.g`. Il est partagé par ElGamal et DSA.

@code b5 generer_domaine
p, q = generer_premier_sur(bits) => p = 2q + 1 avec p et q premiers (bloc 1).
while g == 1 => Le seul mauvais cas est 1 : on recommence.
g = puissance(drbg.entier(2, p - 2), 2, p) => On élève un nombre au hasard **au carré**. Modulo un premier sûr, tout carré différent de 1 engendre le groupe d'ordre q. Pas besoin de chercher plus loin.

@code b5 est_dans_groupe
return 1 <= x < dom.p and puissance(x, dom.q, dom.p) == 1 => Les éléments du groupe sont exactement ceux qui vérifient $x^q = 1$ modulo p. On contrôle **tous** les nombres reçus de l'extérieur.

:::attention Pourquoi vérifier l'appartenance au groupe ?
Un tricheur pourrait envoyer $a = p − 1$, c'est-à-dire −1. Ce nombre est d'ordre 2 : selon que l'exposant secret est pair ou impair, le résultat change, et on apprend un bit du secret. On refuse donc tout nombre hors du groupe.
:::

@code b5 defaut_domaine
if dom.p != 2 * dom.q + 1 => Un auditeur ne fait pas confiance aux paramètres publiés : il les vérifie un par un.
if dom.g == 1 or not est_dans_groupe(dom.g, dom) => Enfin, g doit bien engendrer le groupe d'ordre q.
return None => Aucun défaut. Renvoyer une phrase (plutôt que True/False) permet à l'audit d'afficher la cause exacte.

## Les clés

@code b5 generer_cles
x = drbg.entier(2, dom.q - 1) => Le secret : un nombre au hasard entre 2 et q − 1.
return x, puissance(dom.g, x, dom.p) => La clé publique est $g^x$. On peut la publier : retrouver x est le problème du logarithme discret.

## Chiffrer

@code b5 elgamal_chiffrer
a = puissance(dom.g, r, dom.p) => a = g^r. C'est l'« indice » qui permettra, à celui qui connaît x, de retrouver le masque.
b = puissance(dom.g, vote, dom.p) * puissance(h, r, dom.p) % dom.p => b = g^vote × h^r. Le vote est en exposant, caché par le masque h^r.

:::idee Pourquoi « exponentiel » ?
L'ElGamal classique calcule $b = m × h^r$ : multiplier deux chiffrés **multiplie** les messages. En mettant le vote en exposant, $b = g^v × h^r$, multiplier deux chiffrés **additionne** les votes. C'est cette variante qu'il nous faut.
:::

## Additionner les votes sans les voir

@code b5 elgamal_produit
A, B = 1, 1 => On part de (1, 1), l'élément neutre de la multiplication.
A = A * a % dom.p => On multiplie tous les a ensemble…
B = B * b % dom.p => …et tous les b ensemble.

## Déchiffrer le total

@code b5 elgamal_dechiffrer
return B * inverse_mod(puissance(A, x, dom.p), dom.p) % dom.p => $A^x$ est le masque ; multiplier par son inverse, c'est diviser. Il reste $g^T$.

Voici les calculs du Test 4 du sujet ($x = 3$, $h = 8$, deux OUI avec $r = 4$ et $r = 5$) :

```exec
dom = Domaine(p=23, q=11, g=2)
c1, c2 = elgamal_chiffrer(dom, 8, 1, 4), elgamal_chiffrer(dom, 8, 1, 5)
c1, c2
elgamal_produit(dom, [c1, c2])
elgamal_dechiffrer(dom, 3, 6, 13)
```

Le résultat 4 = $2^2$, donc $T$ = 2 : deux OUI.

## BSGS : retrouver T à partir de g^T

Essayer tous les $T$ de 0 à $N$ marche, mais c'est lent si $N$ est grand. **Baby-step giant-step** (« pas de bébé, pas de géant ») va beaucoup plus vite.

:::idee L'idée
Avec $m$ = racine carrée de $N$, tout nombre s'écrit $T = i × m + j$, avec $i$ et $j$ plus petits que $m$. On range d'abord $g^0, g^1, …, g^{m−1}$ dans une table (pas de bébé). Puis, en partant de $g^T$, on recule de $m$ en $m$ (pas de géant) jusqu'à tomber sur une valeur de la table. Pour un million de bulletins : environ 1000 + 1000 étapes au lieu d'un million.
:::

@code b5 bsgs
while m * m < borne + 1 => m est la racine carrée de (borne + 1), arrondie au-dessus.
table[valeur] = j => La table associe chaque valeur g^j à son exposant j. Un dictionnaire Python retrouve une clé instantanément.
pas_geant = inverse_mod(valeur, dom.p) => À la sortie de la boucle, `valeur` vaut g^m. Multiplier par son inverse, c'est reculer de m dans l'exposant.
if c in table => On est tombé dans la table : c × (g^−m)^i = g^j.
T = i * m + table[c] => On recompose T.
if T <= borne => T ne peut pas dépasser le nombre de bulletins.
raise ErreurGS("BSGS => Rien trouvé : le chiffré est incorrect. On échoue **proprement**, comme le demande le sujet.

:::ex Test 5 du sujet : trouver T tel que 2^T = 9 modulo 23
Borne 10, donc m = 4. Table : 2⁰=1, 2¹=2, 2²=4, 2³=8. $2^4$ = 16, dont l'inverse est 13. On part de 9 : pas dans la table. On calcule 9 × 13 = 117 = 2 modulo 23 : **dans la table**, avec j = 1. Donc T = 1 × 4 + 1 = **5**. Vérification : 2⁵ = 32 = 9 modulo 23.
:::

```exec
bsgs(dom, 9, 10)
```

## La preuve de Chaum-Pedersen (bonus)

Un scrutateur annonce $d = A^x$. Comment être sûr qu'il n'a pas triché sur $d$, **sans** qu'il révèle $x$ ? Il doit prouver que le $x$ de $d = A^x$ est le même que celui de sa clé publique $h = g^x$.

:::idee L'idée : engagement, défi, réponse
1. **Engagement** : il tire un nombre secret $w$ et publie $a1 = g^w$ et $a2 = A^w$.
2. **Défi** : un nombre $c$ qu'il ne peut pas choisir.
3. **Réponse** : il publie $z = w + c × x$.

Tout le monde vérifie que $g^z = a1 × h^c$ et $A^z = a2 × d^c$. S'il a menti sur $d$, il ne peut pas satisfaire les deux égalités, sauf avec une chance infime. Et $z$ ne révèle pas $x$, car $w$ le masque.
:::

@code b5 _defi
donnees = b"CP-GS15" => Au lieu qu'une personne choisisse le défi, on prend une **empreinte** de tous les nombres publics (méthode de Fiat-Shamir). Le scrutateur ne peut pas la choisir. L'étiquette « CP-GS15 » évite toute confusion avec un autre usage du hachage.

@code b5 cp_prouver
d = puissance(A, x, dom.p) => Le déchiffrement partiel.
a1 = puissance(dom.g, w, dom.p) => Les deux engagements, avec le même w.
c = _defi(dom, dom.g, h, A, d, a1, a2) => Le défi dépend de tout, y compris des engagements : impossible de les adapter après coup.
z = (w + c * x) % dom.q => La réponse. C'est un exposant, donc on calcule modulo **q**.

@code b5 cp_verifier
if not est_dans_groupe(nombre, dom) => On vérifie d'abord que tous les nombres sont valides.
c = _defi(dom, dom.g, h, A, d, a1, a2) => Le vérificateur recalcule lui-même le défi.
egalite1 = => g^z = g^(w + cx) = g^w × (g^x)^c = a1 × h^c.
egalite2 = => De même : A^z = A^w × (A^x)^c = a2 × d^c.
return egalite1 and egalite2 => Les deux doivent être vraies.

:::attention w ne doit jamais servir deux fois
Avec deux preuves faites avec le même $w$ : $z1 − z2 = (c1 − c2) × x$, et on retrouve $x$. C'est exactement le même danger qu'avec le $k$ de DSA (attaque 1).
:::

# Bloc 6 : Rabin, l'enveloppe de la clé d'archive

Fichier `blocs/bloc6_rabin.py`. L'archive est chiffrée avec une clé AES. Comment transmettre cette clé au détenteur de l'archive ? On la met dans une « enveloppe » que tout le monde peut fermer mais que lui seul peut ouvrir.

:::idee L'idée
Fermer : élever au carré modulo $n$. Ouvrir : trouver la racine carrée modulo $n$. C'est facile **si on connaît** $p$ **et** $q$ (les facteurs de $n$), et aussi difficile que de factoriser $n$ sinon.
:::

Petit problème : un nombre a **quatre** racines carrées modulo $n = p × q$. Laquelle est la clé ? On place devant la clé une marque reconnaissable : 8 octets 0xB7.

@code b6 =REDONDANCE
REDONDANCE => La marque imposée par le sujet. La chance qu'une mauvaise racine commence aussi par ces 8 octets est de l'ordre de 1 sur $2^{64}$.

@code b6 rabin_envelopper
if len(cle) != 16 => On n'enveloppe que des clés AES-128.
M = octets_vers_entier(REDONDANCE + cle) => M = marque suivie de la clé, soit 24 octets, vus comme un entier.
if M >= n => M doit être plus petit que n, sinon on perdrait de l'information.
return M * M % n => L'enveloppe : M² mod n.

@code b6 rabin_racines
mp = puissance(c, (p + 1) // 4, p) => Comme p vaut 3 modulo 4, cette formule donne directement une racine de c modulo p. C'est **la raison** pour laquelle on choisit p et q ainsi.
_, u, v = bezout(p, q) => On obtient u×p + v×q = 1.
for rp in (mp, -mp) => Deux racines modulo p (+ et −)…
for rq in (mq, -mq) => …fois deux racines modulo q : quatre combinaisons.
racines.append((rp * v * q + rq * u * p) % n) => **Restes chinois** : modulo p, le terme avec p disparaît et v×q vaut 1, donc il reste rp. Modulo q, il reste rq. Ce nombre a donc les bons restes des deux côtés.

:::ex Test 7 du sujet : p = 7, q = 11, m = 20
Chiffrer : 20² = 400 = **15** modulo 77. Modulo 7 : 15 = 1, dont la racine est 1^2 = 1. Modulo 11 : 15 = 4, dont la racine est 4^3 = 64 = 9. Bézout : 7 × (−3) + 11 × 2 = 1. On combine les signes, et on trouve les quatre racines **13, 20, 57, 64**. On retrouve bien 20.
:::

```exec
sorted(rabin_racines(15, 7, 11))
```

@code b6 rabin_ouvrir
if not 0 <= c < n => Une enveloppe valable est comprise entre 0 et n − 1.
for racine in rabin_racines(c, p, q) => On essaie les quatre racines.
if racine * racine % n == c and racine < 256 ** 24 => On vérifie que c'est une vraie racine (c peut être falsifié et ne pas être un carré), et qu'elle tient sur 24 octets.
if M[:8] == REDONDANCE => La bonne racine est celle qui commence par la marque.
return M[8:] => On renvoie la clé, sans la marque.
raise ErreurGS("Rabin : enveloppe invalide => Aucune racine ne convient : échec explicite, comme demandé.

## Une faiblesse à connaître (analyse 5)

En production, $n$ fait 1024 bits, mais $M$ ne fait que 192 bits. Donc $M^2$ fait au plus 384 bits : il est **plus petit que n**, et le modulo ne change rien ! L'enveloppe est un carré ordinaire, et n'importe qui peut en prendre la racine carrée. Le code suit la spécification du sujet ; le script `analyse5_rabin.py` montre le problème.

@code a5 racine_entiere
r = 1 << ((n.bit_length() + 1) // 2) => Méthode de Newton : on part d'un nombre plus grand que la racine…
suivant = (r + n // r) // 2 => …et on prend la moyenne entre r et n/r, qui se rapproche très vite de la racine.
if suivant >= r => Dès que ça ne descend plus, on a trouvé.

@code a5 attaquer
if M * M != c => Si c n'est pas un carré parfait, le modulo a joué son rôle et l'attaque échoue.
return entier_vers_octets(M, 24)[8:] => Sinon on lit directement la clé.

@code a5 main
for bits in (256, 1024) => On compare la taille « démo » et la taille « production ».

```sortie
python -m attaques.analyse5_rabin
```

:::oral À dire à l'oral
« J'ai suivi le format imposé, mais j'ai remarqué que, à 1024 bits, M² est plus petit que n : une simple racine carrée entière suffit. La correction est de compléter M avec de l'aléa jusqu'à la taille de n avant de l'élever au carré, comme le fait le bourrage OAEP. »
:::

# Bloc 7 : DSA, la signature

Fichier `blocs/bloc7_dsa.py`. Signer, c'est prouver qu'on connaît la clé secrète $x$, pour **ce message précis**, sans révéler $x$. Tout le monde peut vérifier avec la clé publique $y = g^x$.

$$ r = (g^k mod p) mod q        s = k^{−1} × (e + x × r) mod q

Ici $e$ est l'empreinte du message, et $k$ un nombre secret utilisé **une seule fois**. La signature est le couple $(r, s)$.

@code b7 dsa_hacher
return octets_vers_entier(hash_gs(message)) % dom.q => On ne signe pas le message entier mais son empreinte, vue comme un nombre modulo q.

## Le nombre k, déterministe

@code b7 dsa_nonce
graine = entier_vers_octets(x, longueur) + hash_gs(message) + entier_vers_octets(compteur, 4) => k est calculé à partir de la clé secrète, de l'empreinte du message et d'un compteur. Personne ne peut le prévoir sans x, et deux messages différents donnent deux k différents.
kdf_gs(graine, longueur + 8) => On produit 8 octets de plus que nécessaire : le « modulo » qui suit devient pratiquement sans biais.
% (dom.q - 1) + 1 => On obtient un nombre entre 1 et q − 1, jamais 0.

:::oral Pourquoi un k déterministe ?
« Si k est réutilisé ou prévisible, la clé privée est perdue (attaque 1). En calculant k à partir du message et de la clé, on ne dépend plus d'un générateur aléatoire au moment de signer. La norme RFC 6979 fait la même chose. »
:::

## Signer

@code b7 dsa_signer_avec_k
r = puissance(dom.g, k, dom.p) % dom.q => r dépend seulement de k.
s = inverse_mod(k, dom.q) * (e + x * r) % dom.q => s mélange le message (e), la clé (x) et k. Cette fonction « de bas niveau » accepte un k imposé : elle sert aux tests et à l'attaque 1.

@code b7 dsa_signer
while True => On essaie avec compteur = 0, puis 1, etc.
if pgcd(k, dom.q) == 1 => k doit être inversible (toujours vrai quand q est premier, mais le sujet demande de le vérifier).
if r != 0 and s != 0 => Une signature avec r = 0 ou s = 0 est interdite.
compteur = compteur + 1 => En cas de refus, on change le compteur, donc k.

## Vérifier

@code b7 dsa_verifier_hache
if not (0 < r < dom.q and 0 < s < dom.q) => On refuse les valeurs hors bornes.
w = inverse_mod(s, dom.q) => L'inverse de s.
v = puissance(dom.g, u1, dom.p) * puissance(y, u2, dom.p) % dom.p % dom.q => On calcule $g^{e×w} × y^{r×w}$.
return v == r => La signature est valable si on retombe sur r.

:::idee Pourquoi cela marche
De $s = k^{−1}(e + xr)$ on tire $k = w(e + xr) = u1 + x × u2$. Donc $g^{u1} × y^{u2} = g^{u1 + x u2} = g^k$, qui redonne bien $r$. Le vérificateur retrouve $g^k$ sans connaître ni $k$ ni $x$.
:::

@code b7 dsa_verifier
return est_dans_groupe(y, dom) and => On vérifie aussi que la clé publique est valide, puis la signature de l'empreinte du message.

Voici le Test 6 du sujet ($x = 3$, $y = 8$, $k = 5$, et deux messages d'empreintes 7 et 8) :

```exec
dsa_signer_avec_k(dom, 3, 7, 5)
dsa_signer_avec_k(dom, 3, 8, 5)
dsa_verifier_hache(dom, 8, 7, 9, 9)
```

Les deux signatures ont le même $r = 9$ : c'est la trace visible de la réutilisation de $k$, exploitée par l'attaque 1.

# Le fichier libgs15.py

Ce fichier ne contient aucun calcul. Il importe les fonctions des 7 blocs pour que le reste du projet écrive simplement `from libgs15 import hash_gs`. C'est le « guichet unique » de la bibliothèque, au nom demandé par le sujet. La liste des imports sert aussi de table des matières : on y lit, bloc par bloc, tout ce que la bibliothèque sait faire.
