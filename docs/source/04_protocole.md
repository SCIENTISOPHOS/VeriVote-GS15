#! Partie C - L'élection : le protocole phase par phase | Comment les blocs s'assemblent pour organiser un vote

# Les outils communs : formats.py

Fichier `verivote/formats.py`. Ces petites fonctions sont utilisées par toutes les phases.

:::idee La règle de robustesse
Un fichier peut être absent, tronqué ou **fabriqué par un pirate**. Le programme ne doit jamais planter avec un message Python incompréhensible. Toute donnée lue est donc vérifiée, et tout problème devient une `ErreurVeriVote` avec une phrase claire.
:::

@code f ErreurVeriVote
class ErreurVeriVote(Exception): => L'erreur de l'application. `ErreurGS` est celle de la bibliothèque. Les deux sont affichées proprement.

## Où sont les fichiers ?

@code f Chemins@entete
class Chemins => Un objet qui connaît l'emplacement de tous les fichiers d'une élection.

@code f Chemins.__init__
if dossier is None => Si on ne précise pas le dossier, on prend celui d'`election.json`, ou à défaut `data`.
self.election = election or os.path.join(dossier, "election.json") => Chaque fichier public a un emplacement par défaut, remplaçable par une option (`--board`, `--resultat`…).
self.autorite = => Les fichiers secrets. En vrai, chacun serait sur l'ordinateur de son propriétaire ; ici on les réunit pour la démonstration.

@code f Chemins.scrutateur
return os.path.join => Un fichier de clé par scrutateur.

@code f Chemins.electeur
return os.path.join => Un fichier de clé par électeur.

## Lire et écrire

@code f canon
return json.dumps(objet, sort_keys=True, separators=(",", ":")).encode("ascii") => La **forme canonique** : clés triées, aucun espace. C'est indispensable pour signer, car `{"a":1,"b":2}` et `{"b": 2, "a": 1}` représentent le même objet mais auraient des empreintes différentes.

@code f sans
return {cle: valeur => Copie d'un dictionnaire en retirant des champs. On l'utilise pour signer un objet **sans** son champ de signature.

@code f lire_octets
except FileNotFoundError => Un fichier absent donne une phrase claire.

@code f decoder_json
except UnicodeDecodeError => Le fichier contient des octets qui ne sont pas du texte.
except (ValueError, RecursionError) => Le JSON est mal écrit, ou volontairement imbriqué des milliers de fois pour faire planter le programme.

@code f lire_json
return decoder_json => Lire puis décoder.

@code f ecrire_octets
os.makedirs => Crée le dossier s'il n'existe pas.

@code f ecrire_json
indent=1 => Écriture lisible par un humain, une valeur par ligne.

## Vérifier les données

@code f exiger
if not condition => Le raccourci le plus utilisé : `exiger(ce qui doit être vrai, "message sinon")`.

@code f est_entier
return isinstance(valeur, int) and not isinstance(valeur, bool) => Piège de Python : `True` est considéré comme l'entier 1. On l'exclut.

@code f est_liste_entiers
all(est_entier(v) for v in valeur) => Vérifie que c'est une liste, de la bonne longueur, qui ne contient que des entiers.

@code f exiger_champs
for nom, type_attendu in champs.items() => On donne la liste des champs attendus avec leur type ; la fonction vérifie qu'ils sont tous là et corrects.

## Signer un objet JSON

@code f signer_json
message = canon(sans(objet, champ, *ignorer)) => On signe la forme canonique de l'objet, sans le champ de signature lui-même.
objet[champ] = list(dsa_signer(dom, x, message)) => On ajoute la signature [r, s] à l'objet.

@code f signature_valide
if not est_liste_entiers(objet.get(champ), 2) => La signature doit être une liste de deux entiers.
return dsa_verifier => On reconstruit exactement le même message, puis on vérifie.

## Mesurer le temps

@code f Chrono@entete
class Chrono: => S'utilise avec `with chrono.etape("nom"):` ; la durée du bloc est enregistrée sous ce nom.

@code f Chrono.__init__
self.temps = {} => Un dictionnaire nom → durée.

@code f Chrono.etape
debut = time.perf_counter() => L'heure au début du bloc.
yield => Ici s'exécute le contenu du `with`.
self.temps[nom] = => On additionne, car une étape peut être répétée.

@code f Chrono.lignes
return => Prépare l'affichage.

# Phase 1 : créer l'élection

Fichier `verivote/phase1_creation.py`, commandes `setup` et `keygen`.

@code p1 =MODES,ECHAUFFEMENT
"demo" => De petits nombres pour aller vite : p de 128 bits.
"production" => Les tailles du sujet : p de 1024 bits, Rabin avec deux premiers de 512 bits.
ECHAUFFEMENT => Le nombre de sorties du DRBG jetées au démarrage (voir bloc 4).

@code p1 nouveau_drbg
return DRBG(n, echauffement=ECHAUFFEMENT) => Un générateur neuf, avec une graine de 32 octets fournie par le système.

## Le fichier election.json

Voici le vrai fichier créé au chapitre 4 :

```fichier
election.json
```

| Champ | Signification |
| `id` | identifiant unique de l'élection : empêche de réutiliser un bulletin d'un autre vote |
| `p`, `q`, `g` | le domaine |
| `h` | la clé publique de l'élection, avec laquelle on chiffre les votes |
| `h_scrutateurs` | la clé publique de chaque scrutateur ; leur produit vaut `h` |
| `y_autorite` | la clé publique de l'autorité, pour vérifier ses signatures |
| `n_archive` | le module Rabin, pour l'enveloppe de l'archive |
| `sig_autorite` | la signature de tout le reste par l'autorité |

@code p1 lire_election
exiger_champs(election, { => Tous les champs, avec leur type.
exiger(election["mode"] in MODES => On vérifie la **forme** : mode connu, choix distincts…
exiger(7 <= p < 2 ** 4096 => …et des tailles raisonnables. Un pirate pourrait mettre un nombre d'un million de chiffres pour bloquer le programme.
for nombre in [g, election["h"], election["y_autorite"]] + parts => Les clés publiques doivent être entre 2 et p − 1.
return election, Domaine(p, q, g) => On renvoie l'élection et son domaine, prêts à servir.

@code p1 charger_election
exiger(signature_valide => Avant d'utiliser une élection, on vérifie qu'elle est bien signée. L'audit, lui, appelle `lire_election` : il veut continuer après une signature fausse pour donner un rapport complet.

@code p1 charger_secret
exiger(secret["election"] == election["id"] => On évite l'erreur classique : utiliser la clé d'une autre élection.

## Le registre des électeurs

L'autorité certifie que « la clé publique $y$ appartient à tel électeur ». Sans cela, n'importe qui pourrait inventer des électeurs.

@code p1 message_certificat
return canon => Le texte signé contient l'identifiant de l'élection : un certificat ne peut pas être réutilisé ailleurs.

@code p1 certifier
signature = dsa_signer => L'autorité signe ce texte.
return {"electeur": electeur, "y": y, "cert": list(signature)} => Une entrée du registre.

@code p1 defaut_certificat
if (not isinstance(entree, dict) => D'abord la forme, ensuite le sens.
if electeur in deja_inscrits => Un électeur inscrit deux fois pourrait avoir deux clés.
if not est_dans_groupe(y, dom) => Sa clé doit être un élément du groupe.
if not dsa_verifier => Enfin, la signature de l'autorité.

@code p1 charger_registre
defaut = defaut_certificat => On examine chaque entrée.
defauts.append(defaut) => Une mauvaise entrée est **écartée et signalée**, sans bloquer toute l'élection.

@code p1 exiger_nom_valide
re.fullmatch(r"[\w-]{1,50}", nom) => Le nom devient un nom de fichier. On interdit `/`, `\` et `.` : sinon quelqu'un s'appelant `../../fichier` ferait écrire ailleurs sur le disque.

@code p1 creer_cles_electeur
x, y = generer_cles(dom, drbg) => Le couple secret / public de l'électeur, pour signer.

## La commande setup

@code p1 creer_election
exiger(ecraser or not os.path.exists(chemins.election) => On refuse d'effacer une élection existante, sauf demande explicite.
exiger(len({nom.lower() for nom in electeurs}) == len(electeurs) => Windows ne distingue pas `E1.json` de `e1.json` : on refuse deux noms qui se confondraient.
parts = [generer_cles(dom, drbg) for _ in range(nb_scrutateurs)] => Chaque scrutateur a son propre couple $(x_i, h_i)$.
h = h * h_i % dom.p => Le produit des $h_i = g^{x_i}$ vaut $g^{x_1 + x_2 + x_3}$. C'est la clé publique d'un secret $x$ = somme des $x_i$ que **personne ne calcule jamais**.
election = { => On rassemble toutes les données publiques…
signer_json(dom, x_autorite, election, "sig_autorite") => …et l'autorité les signe.
ecrire_json(chemins.autorite => Chaque secret va dans son propre fichier.
cles = creer_cles_electeur(election, dom, nom, drbg) => On crée les clés des électeurs (dans la réalité, chacun le ferait chez soi).
entrees.append(certifier => L'autorité certifie chaque clé publique.
ecrire_octets(chemins.board, b"") => L'urne commence vide.

@code p1 inscrire_electeur
exiger(nom.lower() not in => On ne peut pas être inscrit deux fois.
registre["electeurs"].append => On ajoute une entrée certifiée au registre.

:::oral Le secret partagé
« La clé de déchiffrement n'existe nulle part. Chaque scrutateur a une part x_i, et la clé publique est le produit des g^x_i. Pour déchiffrer, chacun calcule A^x_i, et on multiplie les résultats. Un scrutateur seul, ou même deux, ne peuvent rien lire. »
:::

# Phase 2 : voter

Fichier `verivote/phase2_vote.py`, commande `vote`.

:::idee Un bulletin = une case par choix
Avec les choix [NON, OUI], voter OUI revient à chiffrer **0** pour NON et **1** pour OUI. Comme chaque chiffré utilise un hasard différent, on ne peut pas voir laquelle des cases contient le 1. Avec 3 choix, il y a simplement 3 cases.
:::

@code p2 creer_bulletin
for j in range(len(election["choix"])) => Une case par choix.
vote = 1 if j == indice_choix else 0 => 1 pour le choix de l'électeur, 0 ailleurs.
r = drbg.entier(1, dom.q - 1) => Un nouvel aléa à **chaque** chiffré. Le réutiliser permettrait de comparer les votes.
a_j, b_j = elgamal_chiffrer => On chiffre avec la clé publique de l'élection.
bulletin = {"election": election["id"] => Le bulletin contient l'identifiant de l'élection, l'électeur et le numéro de ligne.
return signer_json(dom, cles["x"], bulletin) => L'électeur signe l'ensemble.

:::attention Pourquoi signer le numéro de ligne ?
Un pirate pourrait **recopier** l'ancien bulletin d'Alice à la fin du fichier : la signature serait valable et le « dernier vote » d'Alice redeviendrait l'ancien. Comme le numéro est signé, la copie a un numéro qui ne correspond pas à sa place : elle est rejetée.
:::

@code p2 voter
election, dom = charger_election => On vérifie la signature de l'élection avant de chiffrer quoi que ce soit.
exiger(choix in election["choix"] => Un choix inconnu est refusé, avec la liste des choix possibles.
bordereau = Bordereau(chemins.board, election["id"]) => On ouvre l'urne, ce qui vérifie toute la chaîne.
num, recu = bordereau.ajouter(bulletin) => On dépose et on obtient un **reçu**, l'empreinte finale de la chaîne.

# Phase 3 : le bordereau, une urne transparente

Fichier `verivote/phase3_bordereau.py`. Le fichier `board.jsonl` contient une ligne par bulletin. Voici la première ligne de notre élection, mise en forme :

```fichier
board.jsonl
```

`a` et `b` contiennent les deux chiffrés (NON et OUI). Impossible de deviner le vote. `h` est l'empreinte de tout ce qui **précède**.

<figure><svg viewBox="0 0 760 130" width="100%">
<defs><marker id="g" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#6a3fb5"/></marker></defs>
<g font-size="12" text-anchor="middle"><g fill="#eef3fb" stroke="#12306b"><rect x="140" y="15" width="170" height="76" rx="6"/><rect x="350" y="15" width="170" height="76" rx="6"/><rect x="560" y="15" width="170" height="76" rx="6"/></g>
<rect x="5" y="35" width="95" height="36" rx="6" fill="#12306b"/><text x="52" y="58" fill="#fff">H(DEBUT‖id)</text>
<g fill="#12306b" font-weight="bold"><text x="225" y="36">ligne 0</text><text x="435" y="36">ligne 1</text><text x="645" y="36">ligne 2</text></g>
<g fill="#6a3fb5"><text x="225" y="58">h = h0</text><text x="435" y="58">h = H(h0 ‖ bulletin 0)</text><text x="645" y="58">h = H(h1 ‖ bulletin 1)</text></g>
<g fill="#4a5468"><text x="225" y="79">bulletin 0</text><text x="435" y="79">bulletin 1</text><text x="645" y="79">bulletin 2</text></g>
<g stroke="#6a3fb5" stroke-width="2" marker-end="url(#g)"><path d="M100,53 H138"/><path d="M310,53 H348"/><path d="M520,53 H558"/></g>
<text x="380" y="118" fill="#c0392b">Modifier le bulletin 0 change l'empreinte attendue à la ligne 1, puis à la ligne 2… : la fraude se voit.</text></g></svg></figure>

@code p3 empreinte_initiale
return hash_gs(b"DEBUT" => La formule du sujet. Comme elle dépend de l'élection, on ne peut pas transplanter une chaîne dans une autre élection.

@code p3 empreinte_suivante
return hash_gs(h + canon(sans(ligne, "h"))) => On hache l'empreinte précédente suivie du bulletin.

@code p3 lire_lignes
while lignes and lignes[-1].strip() == b"" => Le fichier finit par un retour à la ligne : on retire la ligne vide.

@code p3 cause_rupture
return ("la ligne %d a été modifiée => Quand l'empreinte de la ligne i est fausse, c'est la ligne i − 1 qui a changé ou disparu, ou bien la ligne i qui n'est pas à sa place. L'empreinte seule ne permet pas de trancher : on le dit honnêtement.

@code p3 verifier_chaine
for i, texte in enumerate(lignes) => On relit les lignes dans l'ordre, avec leur numéro.
ligne = decoder_json => Une ligne illisible est signalée avec son numéro.
if ligne["h"] != h.hex() => L'empreinte écrite doit être celle que l'on recalcule.
h = empreinte_suivante(h, ligne) => On avance d'un maillon.
return bulletins, h => On renvoie aussi la dernière empreinte : elle résume **toute** l'urne en 16 octets, et le procès-verbal la signera.

@code p3 Bordereau@entete
class Bordereau: => Représente l'urne ouverte pendant le vote.

@code p3 Bordereau.__init__
bulletins, self.h = verifier_chaine => À l'ouverture, on vérifie toute la chaîne : impossible de voter dans une urne déjà falsifiée.

@code p3 Bordereau.ajouter
ligne = dict(bulletin, h=self.h.hex()) => On ajoute au bulletin l'empreinte de ce qui précède.
with open(self.chemin, "ab") => Le mode « ab » (*append binary*) ne permet que d'**ajouter à la fin**.
self.h = empreinte_suivante => On met à jour l'empreinte, qui sert aussi de reçu.

# Phase 4 : dépouiller

Fichier `verivote/phase4_depouillement.py`, commande `tally`. Quatre étapes : trier, multiplier, déchiffrer à plusieurs, lire le total.

## Étape 1 : trier les bulletins

@code p4 =CHAMPS_BULLETIN
CHAMPS_BULLETIN => La liste exacte des champs d'un bulletin, ni plus ni moins.

@code p4 motif_rejet
if set(bulletin) != CHAMPS_BULLETIN => **D'abord la forme.** Des champs en trop ou manquants : rejet.
if (not isinstance(bulletin["electeur"], str) => Les types : après ce test, on peut calculer sans risque de plantage.
if bulletin["election"] != election["id"] => **Ensuite le sens.** Bulletin d'une autre élection.
if bulletin["num"] != num => Bulletin recopié ou déplacé.
if bulletin["electeur"] not in cles_publiques => Personne non inscrite.
if not all(est_dans_groupe(nombre, dom) => Nombres invalides.
if not signature_valide( => La signature en dernier, car c'est le calcul le plus long. On ignore le champ `h`, ajouté après la signature.
return None => Tout est bon.

@code p4 trier_bulletins
for num, bulletin in enumerate(bulletins) => On lit l'urne dans l'ordre.
electeur = None => Si le nom est une donnée piégée, on ne la recopie pas dans le procès-verbal.
if electeur in dernier => L'électeur avait déjà un bulletin valable : l'ancien est exclu, avec le motif « remplacé ».
dernier[electeur] = num => On retient son bulletin le plus récent.
return sorted(dernier.values()), exclusions => Les bulletins retenus et la liste **publique** des exclusions.

:::attention Un bulletin invalide n'annule pas le précédent
Si le second vote d'Alice est incorrect, son premier vote reste compté. Sinon, un pirate pourrait annuler son vote en déposant n'importe quoi à son nom.
:::

## Étape 2 : multiplier

@code p4 multiplier_bulletins
for j in range(len(election["choix"])) => Un produit séparé pour chaque choix.
chiffres = [(bulletins[num]["a"][j] => On prend la case j de chaque bulletin retenu.
A_j, B_j = elgamal_produit(dom, chiffres) => Le produit : c'est le total chiffré du choix j.

## Étape 3 : déchiffrer à plusieurs

@code p4 dechiffrer_part
d, preuve = cp_prouver(dom, secret["x"], secret["h"], A_j, drbg.entier(1, dom.q - 1)) => Le scrutateur calcule $d = A^{x_i}$ et la preuve de Chaum-Pedersen, avec un aléa neuf. Il ne voit que le **produit**, jamais un bulletin.

@code p4 assembler_parts
masque = masque * part["d"][j] % dom.p => $A^{x_1} × A^{x_2} × A^{x_3} = A^{x_1 + x_2 + x_3} = A^x$ : le masque complet apparaît sans que $x$ ait été calculé.
resultat.append(B_j * inverse_mod(masque, dom.p) % dom.p) => On divise B par le masque : il reste $g^T$.

## La commande complète

@code p4 depouiller
cles_publiques, defauts = charger_registre => On lit le registre et on affiche les entrées suspectes.
bulletins, h_final = verifier_chaine => On refuse de dépouiller une urne falsifiée.
retenus, exclusions = trier_bulletins => Étape 1.
A, B = multiplier_bulletins => Étape 2.
for i, h_i in enumerate(election["h_scrutateurs"], start=1) => Étape 3 : chacun son tour.
exiger(secret["h"] == h_i => On vérifie que c'est la bonne clé.
T = [bsgs(dom, g_T, len(retenus)) => Étape 4 : on lit chaque total, au plus égal au nombre de bulletins.
except ErreurGS => Si aucun total ne convient, on l'annonce clairement.
resultat = { => Le procès-verbal contient tout ce qu'il faut pour **revérifier** : le produit, les parts, les preuves, les exclusions, l'empreinte de l'urne.
ecrire_json(chemins.resultat, signer_json => Il est signé par l'autorité.

Le procès-verbal réel de notre élection (un seul scrutateur est montré) :

```fichier
resultat.json
```

# Phase 5 : archiver

Fichier `verivote/phase5_archivage.py`, commande `archive`. On conserve l'urne et le résultat dans un fichier chiffré.

:::idee Le chiffrement hybride
AES est rapide mais demande une clé partagée. Rabin permet de transmettre un secret, mais seulement un petit nombre. On combine les deux : **AES chiffre le fichier, Rabin chiffre la clé AES**. HTTPS et PGP font la même chose.
:::

@code p5 chiffrer_authentifie
cle_mac = kdf_gs(cle + b"GS15-archive-MAC", 16) => On ne réutilise jamais la même clé pour deux usages : une clé pour chiffrer, une autre (dérivée) pour le HMAC.
chiffre = aes_ctr(cle, nonce, clair) => Chiffrement CTR.
return nonce + chiffre + hmac_gs(cle_mac, nonce + chiffre) => On colle les trois morceaux. Le HMAC porte sur le texte **chiffré**.

:::attention Pourquoi un HMAC en plus du chiffrement ?
En mode CTR, inverser un bit du chiffré inverse le même bit du clair : un pirate peut modifier un contenu qu'il ne peut pas lire ! Le HMAC détecte la moindre modification.
:::

@code p5 dechiffrer_authentifie
exiger(len(donnees) >= 24 => Il faut au moins le nonce (8) et le HMAC (16).
nonce, chiffre, mac = => On redécoupe les trois morceaux.
exiger(egalite_sure(mac => On vérifie **avant** de déchiffrer : on ne traite jamais une donnée falsifiée.

@code p5 contenu_a_archiver
return canon => Les deux fichiers sont réunis dans un seul objet JSON.

@code p5 archiver
cle, nonce = drbg.octets(16), drbg.octets(8) => Une clé AES et un nonce neufs, tirés du DRBG.
enveloppe = rabin_envelopper(cle, election["n_archive"]) => La clé est enveloppée avec la clé publique d'archive.
"empreinte_archive": => `archivage.json` contient la taille et les empreintes, pour détecter tout changement.
signer_json(dom, autorite["x"], archivage) => L'autorité signe ce descriptif.

@code p5 ouvrir_archive
cle = rabin_ouvrir => Avec p et q, on retrouve la clé AES…
return dechiffrer_authentifie(cle, donnees) => …puis on vérifie et on déchiffre.

@code p5 extraire_archive
contenu = decoder_json => On retrouve l'objet JSON d'origine.
for nom in ("board.jsonl", "resultat.json") => On réécrit les deux fichiers. Les noms sont fixés par le programme, jamais lus dans l'archive.

# Phase 6 : l'audit

Fichier `verivote/phase6_audit.py`, commande `audit` ou `gsaudit.py`. **C'est la phase la plus importante** : elle permet à n'importe qui de vérifier l'élection, sans faire confiance à personne et sans aucun secret.

## Le rapport

@code p6 =ERREURS_PREVUES
ERREURS_PREVUES => Tout ce qu'une donnée fausse peut provoquer pendant un calcul. L'audit les transforme en « ÉCHEC » au lieu de planter.

@code p6 Rapport@entete
class Rapport: => La liste des contrôles effectués.

@code p6 Rapport.__init__
self.controles = [] => Vide au départ.

@code p6 Rapport.noter
self.controles.append => Un résultat : statut, nom, détail.

@code p6 Rapport.controler
self.noter("OK", nom, fonction(*arguments)) => On exécute le contrôle. S'il renvoie une phrase, il est réussi.
except ERREURS_PREVUES => S'il lève une erreur, il a échoué, et l'erreur donne la cause.
if not isinstance(erreur, (ErreurVeriVote, ErreurGS)) => Une erreur Python brute vient d'une donnée absurde : on l'indique.

@code p6 Rapport.nombre
return sum => Compte les contrôles d'un statut donné.

@code p6 Rapport.succes
return self.nombre("ÉCHEC") == 0 => L'audit réussit s'il n'y a aucun échec.

@code p6 Rapport.texte
lignes.append("VERDICT => L'affichage final.

## Les contrôles

@code p6 Audit@entete
class Audit: => Chaque méthode est **un** contrôle. Elle renvoie une phrase si tout va bien, ou lève une erreur avec la cause.

@code p6 Audit.__init__
self.chemin_cle_archive => Facultatif : seul le détenteur de l'archive peut faire le dernier contrôle.

### L'élection

@code p6 Audit.lecture_election
self.election, self.dom => On garde les données lues pour les contrôles suivants.

@code p6 Audit.signature_election
exiger(signature_valide => Le fichier est-il bien celui de l'autorité ?

@code p6 Audit.parametres
defaut = defaut_domaine(self.dom) => On reteste que p et q sont premiers et que g est correct. Une autorité malhonnête pourrait publier un p « piégé ».
bits == attendu => La taille doit correspondre au mode annoncé.

@code p6 Audit.cles_publiques
exiger(produit == self.election["h"] => La clé de l'élection doit être le produit des clés des scrutateurs. Sinon, quelqu'un détiendrait peut-être une clé cachée.

### Le registre et l'urne

@code p6 Audit.registre
exiger(not defauts => Un seul certificat faux suffit à faire échouer ce contrôle.

@code p6 Audit.chaine
self.bulletins, self.h_final = verifier_chaine => On recalcule toute la chaîne d'empreintes.

@code p6 Audit.tri_des_bulletins
self.retenus, self.exclusions = trier_bulletins => On refait **le même tri que le dépouillement**, avec la même fonction, à partir des données publiques.

### Le procès-verbal

@code p6 Audit.lecture_pv
exiger_champs(pv, => Forme du fichier, puis appartenance au groupe de A et B.

@code p6 Audit.signature_pv
exiger(signature_valide => Signature de l'autorité.

@code p6 Audit.pv_meme_bordereau
exiger(self.pv["nb_lignes"] == len(self.bulletins) => Une ligne ajoutée ou retirée après le dépouillement se voit au nombre…
exiger(self.pv["h_board"] == self.h_final.hex() => …et toute modification se voit à l'empreinte finale.

@code p6 Audit.pv_memes_bulletins
nouvelles = => On cherche les bulletins qui sont rejetés aujourd'hui mais ne l'étaient pas au dépouillement : cela désigne la **ligne exacte, l'électeur et la cause**.
exiger(self.pv["retenus"] == self.retenus => Les deux listes doivent être identiques.

@code p6 Audit.pv_produit
exiger(A == self.pv["A"] and B == self.pv["B"] => On refait la multiplication et on compare.

@code p6 Audit.pv_preuves
exiger(cp_verifier(self.dom, h_i, self.pv["A"][j], part["d"][j], part["preuves"][j]) => On vérifie chaque preuve. Un scrutateur menteur est nommé.

@code p6 Audit.pv_totaux
puissance(self.dom.g, T[j], self.dom.p) == g_T => Pas besoin de BSGS : on calcule $g^T$ avec le T annoncé et on compare.

@code p6 Audit.pv_somme
exiger(somme == nb => Chaque bulletin contient un seul 1, donc le total des voix doit être égal au nombre de bulletins.

### L'archive

@code p6 Audit.signature_archivage
exiger(signature_valide => Descriptif signé par l'autorité.

@code p6 Audit.empreinte_archive
hash_gs(donnees).hex() == self.archivage["empreinte_archive"] => L'archive n'a pas changé d'un seul octet.

@code p6 Audit.archive_a_jour
exiger(hash_gs(lire_octets(chemin)).hex() == self.archivage[champ] => L'urne et le procès-verbal sont ceux qui ont été archivés.

@code p6 Audit.dechiffrement_archive
exiger(clair == contenu_a_archiver(self.chemins) => Avec la clé d'archive, on vérifie que le contenu chiffré est bien le bon.

## L'enchaînement

@code p6 Audit.executer
if not controler("Lecture d'election.json" => Sans élection lisible, rien d'autre n'est possible.
self.cles_electeurs = None => Reste à None si le registre est illisible.
tri_ok = chaine_ok and self.cles_electeurs is not None => Si l'urne est cassée, on ne prétend pas avoir vérifié les bulletins : « NON ÉVALUÉ ».
if controler("PV : preuves des scrutateurs" => Les totaux n'ont de sens que si les preuves sont bonnes.
if self.chemin_cle_archive is None => Sans la clé, on signale que ce contrôle n'a pas été fait, au lieu de le cacher.

@code p6 auditer
return Audit(chemins, chemin_cle_archive).executer() => Le point d'entrée utilisé par la commande et par les tests.

Le fichier `gsaudit.py` appelle simplement cette commande : le sujet demande un outil d'audit de ce nom.

:::oral Pourquoi l'audit est-il convaincant ?
« L'auditeur refait tout avec les données publiques : tri, produit, preuves, totaux. Même si l'autorité est malhonnête et re-signe un faux résultat, l'audit échoue, car la signature n'est qu'un contrôle parmi d'autres. Mes tests le vérifient. »
:::

# La simulation

Fichier `verivote/simulation.py`, commande `simulate`. Elle joue une élection complète avec des **tricheurs**, et vérifie que le résultat est quand même juste.

@code sim =BULLETIN_ABIME,LIGNE_PARASITE,INCIDENTS,MODULE_SCENARIO
BULLETIN_ABIME => Le bulletin est lui-même incorrect : la voix est perdue.
LIGNE_PARASITE => Une ligne de trop est ajoutée : la voix de l'électeur compte quand même.
INCIDENTS = => Avec le vote en double, cela fait huit sortes d'incidents.
MODULE_SCENARIO => Un module fixe, uniquement pour le hasard du scénario. La suite du DRBG dépend de la graine **et** du module : pour rejouer une simulation, il faut garder les deux. Les clés et les bulletins, eux, utilisent toujours des modules neufs.

| Incident | Ce que fait le tricheur | Motif d'exclusion attendu |
| signature_invalide | change un nombre de la signature | signature invalide |
| contenu_altere | déplace une voix d'un choix à l'autre | signature invalide |
| hors_groupe | envoie p − 1 et signe correctement | chiffré hors du groupe |
| inconnu | vote sans être inscrit | électeur non inscrit |
| rejeu | recopie un ancien bulletin | numéro incohérent |
| malforme | envoie n'importe quoi | format invalide |
| autre_election | utilise un bulletin d'un autre vote | bulletin d'une autre élection |
| doublon | vote deux fois | remplacé par le bulletin n |

@code sim abimer
bulletin["sig"] = [r, s % (dom.q - 1) + 1] => Une signature fausse, mais dans les bornes : elle passe les contrôles de forme.
bulletin["b"][0] = bulletin["b"][0] * dom.g % dom.p => Multiplier b par g ajoute une voix sans connaître le vote ! C'est l'homomorphisme utilisé par un pirate ; la signature l'en empêche.
bulletin["a"][0] = dom.p - 1 => Un nombre hors du groupe, avec une signature valable : seul le test de groupe peut l'arrêter.

@code sim fabriquer_parasite
intrus = creer_cles_electeur => Un inconnu fabrique ses propres clés, mais n'a pas de certificat.
return ancien => Rejeu : une copie exacte d'un ancien bulletin.
autre = dict(election, id="00" * 8) => La même élection, mais avec un autre identifiant.
return {"a": "0xZZ" => Des données absurdes, pour vérifier que rien ne plante.

@code sim preparer_dossier
temoin = => Un petit fichier marque les dossiers créés par la simulation.
exiger(os.path.exists(temoin) => On n'efface **jamais** un dossier qui ne vient pas d'une simulation.

@code sim simuler
hasard = DRBG( => Le hasard du scénario. Avec `--graine`, on rejoue les mêmes votes et les mêmes incidents (les clés et les chiffrés, eux, changent), pratique pour une démonstration.
vote_attendu = {} => Le simulateur connaît le vrai vote de chacun : il peut calculer le résultat attendu.
def deposer_vote(cles, incident=None) => Une fonction interne qui fait voter un électeur, avec ou sans incident.
drbg = DRBG(n_appareils => Chaque électeur a son propre générateur.
if hasard.entier(1, 10000) <= taux_incidents * 10000 => Avec `--erreur 0.05`, un électeur sur vingt provoque un incident.
conforme = resultat["T"] == attendu => Le dépouillement a-t-il trouvé le bon résultat malgré les tricheurs ?
return conforme and rapport.succes => La simulation réussit si le résultat est juste **et** si l'audit est bon.

```sortie
python -m verivote simulate --electeurs 25 --erreur 0.4 --graine soutenance --dossier {data}/simulation
```

# La ligne de commande

Fichier `verivote/__main__.py`. C'est lui que Python exécute avec `python -m verivote`.

| Commande | Phase | Options principales |
| `setup` | 1 | `--question`, `--choix`, `--electeurs fichier.json` ou `--nb-electeurs`, `--production`, `--scrutateurs` |
| `keygen` | 1 | `--nom` |
| `vote` | 2 et 3 | `--election`, `--cles`, `--choix` |
| `tally` | 4 | `--election`, `--board` |
| `archive` | 5 | `--election` |
| `audit` | 6 | `--election`, `--board`, `--resultat`, `--archive`, `--cle-archive` |
| `ouvrir-archive` | après la 5 | `--cle-archive`, `--sortie` |
| `simulate` | toutes | `--electeurs 1000`, `--erreur 0.05`, `--graine`, `--production` |

Toutes acceptent `--dossier`. **Code de retour** : 0 = succès, 1 = audit ou simulation en échec, 2 = erreur. Un script peut donc savoir si tout s'est bien passé.

@code cli lire_chemins
return Chemins(options.dossier, **{nom: getattr(options, nom, None) => Transforme les options `--election`, `--board`… en un objet `Chemins`. `getattr(…, None)` donne None quand la commande n'a pas cette option.

@code cli afficher_durees
for ligne in chrono.lignes() => Affiche les temps mesurés.

Chaque commande a ensuite sa petite fonction, qui appelle la phase correspondante et renvoie le code de retour :

@code cli commande_setup
noms = ["E%d" % i => Par défaut on crée E1, E2, E3…
noms = lire_json(options.electeurs) => …sauf si on donne un fichier avec la liste des noms.

@code cli commande_keygen

@code cli commande_vote

@code cli commande_tally

@code cli commande_archive

@code cli commande_audit
return 0 if rapport.succes else 1 => Le code 1 signale un audit en échec.

@code cli commande_ouvrir_archive

@code cli commande_simulate

@code cli construire_parseur
parseur = argparse.ArgumentParser => `argparse` (bibliothèque standard) lit les options et fabrique l'aide `--help`.
def ajouter(nom, fonction, aide, fichiers=(), mode=False, dossier=None) => Une aide interne : beaucoup d'options sont communes à plusieurs commandes, on ne les écrit qu'une fois.
commande.set_defaults(fonction=fonction) => On attache à chaque commande la fonction à appeler.
choix_mode = commande.add_mutually_exclusive_group() => `--demo` et `--production` ne peuvent pas être utilisés ensemble.

@code cli main
sys.stdout.reconfigure(errors="replace") => Certains terminaux Windows n'acceptent pas tous les accents : on remplace au lieu de planter.
return options.fonction(options) => Appelle la bonne commande.
except (ErreurVeriVote, ErreurGS) => Les erreurs prévues : une phrase claire et le code 2.
except (OSError, ArithmeticError => Dernier filet de sécurité pour une donnée à laquelle nous n'aurions pas pensé.
