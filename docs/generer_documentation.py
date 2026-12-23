"""
Fabrique docs/Documentation_VeriVote.pdf à partir des textes de docs/source/*.md.

    python docs/generer_documentation.py

Le PDF ne peut pas mentir sur le code :
  - les extraits sont recopiés depuis les fichiers du projet, avec leurs numéros de ligne ;
  - chaque explication est attachée à un morceau de ligne : s'il n'existe plus, on s'arrête ;
  - les exemples (```exec) et les commandes (```sortie) sont réellement exécutés ;
  - on vérifie que chaque fonction, classe et méthode est expliquée.

Notations utilisées dans les textes, en plus d'un Markdown très simple :
  @code alias objet          un extrait, suivi de lignes « morceau de code => explication »
                             (ou « début ... fin => explication » pour plusieurs lignes)
  @code alias =NOM1,NOM2     des constantes ;   @code alias Classe@entete : le début d'une classe
  $g^{ab}$                   une formule dans le texte ;   $$ ... : une formule centrée
  :::idee Titre  ...  :::    un encadré (idee, ex, attention, oral)
"""

import ast
import base64
import contextlib
import glob
import html
import io
import json
import keyword
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tokenize
from concurrent.futures import ThreadPoolExecutor

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(RACINE, "docs")
sys.path.insert(0, RACINE)

ALIAS = {
    "lib": "libgs15.py",
    "b1": "blocs/bloc1_arithmetique.py", "b2": "blocs/bloc2_aes.py", "b3": "blocs/bloc3_hachage.py",
    "b4": "blocs/bloc4_alea.py", "b5": "blocs/bloc5_elgamal.py", "b6": "blocs/bloc6_rabin.py",
    "b7": "blocs/bloc7_dsa.py",
    "f": "verivote/formats.py", "p1": "verivote/phase1_creation.py", "p2": "verivote/phase2_vote.py",
    "p3": "verivote/phase3_bordereau.py", "p4": "verivote/phase4_depouillement.py",
    "p5": "verivote/phase5_archivage.py", "p6": "verivote/phase6_audit.py",
    "sim": "verivote/simulation.py", "cli": "verivote/__main__.py", "gsa": "gsaudit.py",
    "a1": "attaques/attaque1_nonce_dsa.py", "a2": "attaques/attaque2_anniversaires.py",
    "a3": "attaques/attaque3_graine_faible.py", "a4": "attaques/attaque4_bordereau.py",
    "a5": "attaques/analyse5_rabin.py", "a6": "attaques/analyse6_drbg.py",
    "img": "attaques/bonus_image.py", "tests": "lancer_tests.py",
}
NAVIGATEURS = [r"C:\Program Files\Google\Chrome\Application\chrome.exe",
               r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
               "/usr/bin/google-chrome", "/usr/bin/chromium"]
LIGNES_BLOC_COURT = 36              # un extrait plus court n'est jamais coupé entre deux pages


# ---------------------------------------------------------------------------
# Le code source : lecture, coloration, recherche d'un objet
# ---------------------------------------------------------------------------

class Source:
    def __init__(self, fichier):
        self.fichier = fichier
        with open(os.path.join(RACINE, fichier), encoding="utf-8") as f:
            self.texte = f.read()
        self.lignes = self.texte.splitlines()
        self.arbre = ast.parse(self.texte)
        self.colorees = self.colorer()

    def colorer(self):
        """Une version HTML de chaque ligne, avec mots-clés, chaînes et commentaires en couleur."""
        marques = [[] for _ in self.lignes]                 # (début, fin, classe) par ligne
        precedent = None
        for jeton in tokenize.generate_tokens(io.StringIO(self.texte).readline):
            classe = None
            if jeton.type == tokenize.COMMENT:
                classe = "com"
            elif jeton.type == tokenize.STRING:
                debut_instruction = precedent in (None, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT,
                                                  tokenize.NL, tokenize.COMMENT)
                classe = "doc" if debut_instruction and jeton.string.startswith('"""') else "str"
            elif jeton.type == tokenize.NAME and keyword.iskeyword(jeton.string):
                classe = "kw"
            if classe:
                (l1, c1), (l2, c2) = jeton.start, jeton.end
                for ligne in range(l1, l2 + 1):
                    marques[ligne - 1].append((c1 if ligne == l1 else 0,
                                               c2 if ligne == l2 else len(self.lignes[ligne - 1]), classe))
            precedent = jeton.type
        resultat = []
        for ligne, liste in zip(self.lignes, marques):
            position, sortie = 0, []
            for debut, fin, classe in liste:
                sortie.append(html.escape(ligne[position:debut]))
                sortie.append('<span class="%s">%s</span>' % (classe, html.escape(ligne[debut:fin])))
                position = fin
            resultat.append("".join(sortie) + html.escape(ligne[position:]))
        return resultat

    def objets(self):
        """Noms de toutes les fonctions, classes et méthodes."""
        noms = []
        for noeud in self.arbre.body:
            if isinstance(noeud, (ast.FunctionDef, ast.ClassDef)):
                noms.append(noeud.name)
                if isinstance(noeud, ast.ClassDef):
                    noms += ["%s.%s" % (noeud.name, m.name) for m in noeud.body
                             if isinstance(m, ast.FunctionDef)]
        return noms

    def plages(self, objet):
        """Les lignes (début, fin) d'un objet désigné par la notation de @code."""
        if objet.startswith("="):
            voulus, plages = objet[1:].split(","), []
            for noeud in self.arbre.body:
                cibles = getattr(noeud, "targets", [])
                if any(isinstance(c, ast.Name) and c.id in voulus for c in cibles):
                    plages.append((noeud.lineno, noeud.end_lineno))
            if len(plages) != len(voulus):
                raise SystemExit("%s : constante introuvable dans %s" % (self.fichier, objet))
            return plages
        nom, _, entete = objet.partition("@")
        noeuds, trouve = self.arbre.body, None
        for partie in nom.split("."):
            trouve = next((n for n in noeuds if isinstance(n, (ast.FunctionDef, ast.ClassDef))
                           and n.name == partie), None)
            if trouve is None:
                raise SystemExit("%s : objet introuvable : %s" % (self.fichier, objet))
            noeuds = trouve.body
        debut = min([trouve.lineno] + [d.lineno for d in trouve.decorator_list])
        fin = trouve.end_lineno
        if entete:
            premiere = next(n for n in trouve.body if isinstance(n, ast.FunctionDef))
            fin = premiere.lineno - 1
            while not self.lignes[fin - 1].strip():
                fin -= 1
        return [(debut, fin)]


# ---------------------------------------------------------------------------
# Texte -> HTML
# ---------------------------------------------------------------------------

def formule(texte):
    """$g^{ab}$ -> HTML avec exposants et indices."""
    texte = re.sub(" {3,}", "\u2003\u2003", html.escape(texte, quote=False))    # écart entre deux formules
    for signe, balise in (("^", "sup"), ("_", "sub")):
        motif = re.escape(signe) + r"(?:\{([^{}]*)\}|(&\w+;|[^\s{}]))"
        for _ in range(3):
            texte = re.sub(motif, lambda m: "<%s>%s</%s>" % (balise, m.group(1) or m.group(2), balise), texte)
    return texte


def en_ligne(texte):
    """Gras, italique, code et formules à l'intérieur d'une phrase."""
    morceaux = []

    def mettre_de_cote(rendu):
        morceaux.append(rendu)
        return "\x00%d\x00" % (len(morceaux) - 1)

    texte = re.sub(r"`([^`]+)`", lambda m: mettre_de_cote("<code>%s</code>" % html.escape(m.group(1))), texte)
    texte = re.sub(r"\$([^$\n]+)\$", lambda m: mettre_de_cote('<span class="m">%s</span>' % formule(m.group(1))), texte)
    texte = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", texte)
    texte = re.sub(r"(?<![\w*])\*(?=\S)([^*]+?)(?<=\S)\*(?![\w*])", r"<i>\1</i>", texte)
    texte = re.sub(r" ([:;?!»])", "\u00a0\\1", texte).replace("« ", "«\u00a0")  # jamais seuls en début de ligne
    return re.sub("\x00(\\d+)\x00", lambda m: morceaux[int(m.group(1))], texte)


class Document:
    """Convertit les textes et garde la trace de ce qui a été expliqué et exécuté."""

    def __init__(self):
        self.sources = {alias: Source(fichier) for alias, fichier in ALIAS.items()}
        self.expliques = set()
        self.nb_extraits = self.nb_explications = self.nb_exemples = 0
        self.erreurs = []                                   # explications qui ne collent plus au code
        self.espace = {}
        exec("from libgs15 import *", self.espace)
        self.temporaire = tempfile.mkdtemp()
        self.groupe = ThreadPoolExecutor(max_workers=3)
        self.attentes = []                                  # sorties d'attaques encore en cours

    # ----- extraits de code -----------------------------------------------------

    def rendre_code(self, alias, objet, explications):
        source = self.sources[alias]
        plages = source.plages(objet)
        self.expliques.add((alias, objet.split("@")[0]))
        self.nb_extraits += 1
        corps = []
        for k, (a, b) in enumerate(plages):
            if k and a > plages[k - 1][1] + 1:
                corps.append('<span class="sep">   ...</span>')
            corps += ['<span class="ln">%4d</span> %s' % (n, source.colorees[n - 1]) for n in range(a, b + 1)]
        titre = "constantes" if objet[0] == "=" else objet.replace("@entete", " (début)")
        rendu = ('<div class="code%s"><div class="codetitre"><span>%s</span><span class="objet">%s</span>'
                 '<span class="lignes">lignes %d-%d</span></div><pre>%s</pre></div>'
                 % (" court" if len(corps) <= LIGNES_BLOC_COURT else "", source.fichier, titre,
                    plages[0][0], plages[-1][1], "\n".join(corps)))
        if explications:
            numeros = [n for a, b in plages for n in range(a, b + 1)]
            rendu += '<table class="expl">%s</table>' % "".join(
                self.rendre_explication(source, objet, numeros, ligne) for ligne in explications)
        return rendu

    def rendre_explication(self, source, objet, numeros, texte):
        reperes, separateur, explication = texte.partition(" => ")
        if not separateur:
            raise SystemExit("%s : explication sans « => » : %s" % (objet, texte))

        def chercher(extrait, depuis):
            for n in numeros:
                if n >= depuis and extrait.strip() in source.lignes[n - 1]:
                    return n
            self.erreurs.append("%s, %s : « %s » introuvable" % (source.fichier, objet, extrait))
            return numeros[0]

        debut, _, fin = reperes.partition(" ... ")
        a = chercher(debut, self.position if self.position_objet == (source.fichier, objet) else 0)
        b = chercher(fin, a) if fin else a
        self.position, self.position_objet = a, (source.fichier, objet)
        self.nb_explications += 1
        return "<tr><td>%s</td><td>%s</td></tr>" % ("L.%d" % a if a == b else "L.%d-%d" % (a, b),
                                                     en_ligne(explication))

    position, position_objet = 0, None

    # ----- exemples exécutés --------------------------------------------------------

    def executer_python(self, code):
        """Exécute un exemple comme dans la console : chaque expression affiche sa valeur."""
        self.nb_exemples += 1
        sortie = io.StringIO()
        with contextlib.redirect_stdout(sortie):
            for noeud in ast.parse(code).body:
                if isinstance(noeud, ast.Expr):
                    valeur = eval(compile(ast.Expression(noeud.value), "exemple", "eval"), self.espace)
                    if valeur is not None:
                        print(ast.get_source_segment(code, noeud), " ->  ", repr(valeur))
                else:
                    exec(compile(ast.Module([noeud], []), "exemple", "exec"), self.espace)
        return ('<div class="execution"><pre class="entree">%s</pre><pre class="resultat">%s</pre></div>'
                % (html.escape(code), html.escape(sortie.getvalue().rstrip())))

    def lancer_commande(self, commande):
        """Exécute « python ... » depuis la racine ; {data} désigne un dossier temporaire."""
        dossier = os.path.join(self.temporaire, "data")
        arguments = [a.strip('"').replace("{data}", dossier)
                     for a in re.findall(r'"[^"]*"|\S+', commande)][1:]
        resultat = subprocess.run([sys.executable, "-X", "utf8"] + arguments, cwd=RACINE,
                                  capture_output=True, text=True, encoding="utf-8")
        texte = (resultat.stdout + resultat.stderr).replace(dossier + os.sep, "data/").replace(dossier, "data")
        return texte.replace("\\", "/").rstrip(), resultat.returncode

    def rendre_commande(self, contenu):
        """Première ligne : la commande. Lignes suivantes : « garder motif » pour filtrer la sortie."""
        self.nb_exemples += 1
        lignes = contenu.strip().split("\n")
        commande = lignes[0]
        filtres = [ligne[7:] for ligne in lignes[1:] if ligne.startswith("garder ")]

        def finir(resultat):
            texte, code = resultat
            if filtres:
                texte = "\n".join(l for l in texte.split("\n") if any(re.search(f, l) for f in filtres))
            return ('<div class="execution%s"><pre class="entree">&gt; %s</pre><pre class="resultat">%s\n'
                    '<span style="color:#8fa3c8">(code de retour %d)</span></pre></div>'
                    % (" long" if texte.count("\n") > 38 else "", html.escape(commande.replace("{data}", "data")),
                       html.escape(texte), code))

        if "attaques." in commande:                         # indépendantes : lancées en parallèle
            self.attentes.append((self.groupe.submit(self.lancer_commande, commande), finir))
            return "\x01%d\x01" % (len(self.attentes) - 1)
        return finir(self.lancer_commande(commande))

    def rendre_fichier(self, contenu):
        """Montre un fichier de l'élection de démonstration (première ligne seulement si .jsonl)."""
        nom = contenu.strip()
        with open(os.path.join(self.temporaire, "data", nom), encoding="utf-8") as f:
            texte = f.read().rstrip()
        if nom.endswith(".jsonl"):
            texte = json.dumps(json.loads(texte.split("\n")[0]), indent=1, sort_keys=True)
        if nom == "resultat.json":                          # un scrutateur suffit pour comprendre
            pv = json.loads(texte)
            autres, pv["partiels"] = len(pv["partiels"]) - 1, pv["partiels"][:1]
            texte = json.dumps(pv, indent=1, sort_keys=True, ensure_ascii=False)
            texte = texte.replace('"scrutateur": 1\n  }', '"scrutateur": 1\n  }, ... et %d autres scrutateurs' % autres)
        texte = re.sub(r"\[\s+(\d+),\s+(\d+)\s+\]", r"[\1, \2]", texte)
        return ('<div class="execution long"><pre class="entree">%s%s</pre></div>'
                % (html.escape("data/" + nom + (" (première ligne)" if nom.endswith("l") else "") + "\n\n"),
                   html.escape(texte)))

    def rendre_images(self):
        """Les trois images du bonus PBM, converties en BMP pour le navigateur."""
        from attaques import bonus_image
        cle, nonce, clair = bytes(range(16)), bytes(8), bonus_image.dessiner()
        versions = [("Original", clair), ("Chiffrée en ECB", self.espace["aes_ecb"](cle, clair)),
                    ("Chiffrée en CTR", self.espace["aes_ctr"](cle, nonce, clair))]
        cote, rendu = bonus_image.COTE, []
        for titre, donnees in versions:
            lignes = []
            for y in reversed(range(cote)):                 # un BMP se range de bas en haut
                bits = "".join(str(octet % 2) for octet in donnees[y * cote:(y + 1) * cote])
                lignes.append(int(bits, 2).to_bytes(cote // 8, "big"))
            pixels = b"".join(lignes)
            entete = (b"BM" + (62 + len(pixels)).to_bytes(4, "little") + bytes(4) + (62).to_bytes(4, "little")
                      + (40).to_bytes(4, "little") + cote.to_bytes(4, "little") * 2 + b"\x01\0\x01\0" + bytes(24)
                      + b"\xff\xff\xff\0" + bytes(4))
            rendu.append('<div><img src="data:image/bmp;base64,%s">%s</div>'
                         % (base64.b64encode(entete + pixels).decode(), titre))
        return '<div class="images">%s</div>' % "".join(rendu)

    # ----- le Markdown simplifié ------------------------------------------------------

    def convertir(self, texte):
        lignes, sortie, i = texte.split("\n"), [], 0

        def jusqu_a(fin):
            nonlocal i
            debut = i
            while i < len(lignes) and not fin(lignes[i]):
                i += 1
            return lignes[debut:i]

        while i < len(lignes):
            ligne = lignes[i]
            i += 1
            if not ligne.strip():
                continue
            titre = re.match(r"(#{1,3}) (.*)", ligne)
            if titre:
                sortie.append("<h%d>%s</h%d>" % (len(titre.group(1)), en_ligne(titre.group(2)), len(titre.group(1))))
            elif ligne.startswith("#! "):
                nom, _, detail = ligne[3:].partition(" | ")
                sortie.append("<!--PARTIE %s|%s-->" % (nom, detail))
            elif ligne.startswith("@code "):
                _, alias, objet = ligne.split()
                sortie.append(self.rendre_code(alias, objet, jusqu_a(lambda l: not l.strip())))
            elif ligne.startswith("@images"):
                sortie.append(self.rendre_images())
            elif ligne.startswith("```"):
                contenu = "\n".join(jusqu_a(lambda l: l.startswith("```")))
                i += 1
                genre = ligne[3:].strip()
                rendu = {"exec": self.executer_python, "sortie": self.rendre_commande,
                         "fichier": self.rendre_fichier}.get(genre)
                sortie.append(rendu(contenu) if rendu else
                              '<div class="execution"><pre class="entree">%s</pre></div>' % html.escape(contenu))
            elif ligne.startswith(":::"):
                classe, _, titre = ligne[3:].partition(" ")
                contenu = self.convertir("\n".join(jusqu_a(lambda l: l.strip() == ":::")))
                i += 1
                sortie.append('<div class="boite %s"><b class="t">%s</b>%s</div>' % (classe, en_ligne(titre), contenu))
            elif ligne.startswith("$$ "):
                sortie.append('<p class="formule">%s</p>' % formule(ligne[3:]))
            elif ligne.startswith("|"):
                i -= 1
                rangees = [[c.strip() for c in l.strip().strip("|").split(" | ")]
                           for l in jusqu_a(lambda l: not l.startswith("|"))]
                sortie.append("<table>%s</table>" % "".join("<tr>%s</tr>" % "".join(
                    "<%s>%s</%s>" % (balise, en_ligne(c), balise) for c in rangee)
                    for balise, rangee in zip(["th"] + ["td"] * len(rangees), rangees)))
            elif re.match(r"(- |\d+\. )", ligne):
                balise = "ul" if ligne[0] == "-" else "ol"
                i -= 1
                points = []
                for l in jusqu_a(lambda l: not l.strip()):
                    if re.match(r"(- |\d+\. )", l):
                        points.append(l.split(" ", 1)[1])
                    else:
                        points[-1] += " " + l.strip()
                sortie.append("<%s>%s</%s>" % (balise, "".join("<li>%s</li>" % en_ligne(p) for p in points), balise))
            elif ligne.startswith("<"):
                i -= 1
                sortie.append("\n".join(jusqu_a(lambda l: not l.strip())))
            else:
                i -= 1
                sortie.append("<p>%s</p>" % en_ligne(" ".join(jusqu_a(
                    lambda l: not l.strip() or re.match(r"(@|```|:::|#|\||\$\$ )", l)))))
        return "\n".join(sortie)

    def verifier_couverture(self):
        """Liste des fonctions, classes et méthodes oubliées."""
        oublis = []
        for alias, source in self.sources.items():
            cites = {objet for a, objet in self.expliques if a == alias}
            for nom in source.objets():
                classe = nom.split(".")[0]
                entiere = (alias, classe) in self.expliques and not any(o.startswith(classe + ".") for o in cites)
                if nom not in cites and not entiere:
                    oublis.append("%s : %s" % (source.fichier, nom))
        return oublis


# ---------------------------------------------------------------------------
# Titres, sommaire, assemblage
# ---------------------------------------------------------------------------

def numeroter(corps):
    """Numérote les titres et renvoie (HTML, entrées du sommaire)."""
    entrees, compteurs = [], [0, 0]

    def remplacer(m):
        if m.group("partie"):
            nom, detail = m.group("partie").split("|")
            entrees.append((0, None, "", nom))
            return '<div class="debut"><div class="partie">%s<span>%s</span></div>%s</div>' % (
                nom, detail, titre(1, m.group("t1")))
        return titre(int(m.group("n")), m.group("t2"))

    def titre(niveau, texte):
        if niveau == 1:
            compteurs[0], compteurs[1] = compteurs[0] + 1, 0
            numero = "%d" % compteurs[0]
        else:
            compteurs[1] += 1
            numero = "%d.%d" % tuple(compteurs)
        ancre = "s%03d" % (len(entrees) + 1)
        entrees.append((niveau, ancre, numero, texte))
        return '<h%d id="%s"><span class="num">%s</span> <span>%s</span></h%d>' % (niveau, ancre, numero, texte, niveau)

    corps = re.sub(r"<!--PARTIE (?P<partie>.*?)-->\s*<h1>(?P<t1>.*?)</h1>|<h(?P<n>[12])>(?P<t2>.*?)</h(?P=n)>",
                   remplacer, corps, flags=re.S)
    return corps, entrees


def sommaire(entrees, pages):
    lignes = ['<section class="sommaire"><div class="titre-sommaire">Sommaire</div>']
    for niveau, ancre, numero, texte in entrees:
        if niveau == 0:
            lignes.append('<div class="partie-s">%s</div>' % texte)
        else:
            lignes.append('<a class="n%d" href="#%s"><span class="num">%s</span><span>%s</span><span class="pts">'
                          '</span><span class="pg">%s</span></a>' % (niveau, ancre, numero, texte, pages.get(ancre, "")))
    return "\n".join(lignes + ["</section>"])


def compter_tests():
    total = 0
    for fichier in glob.glob(os.path.join(RACINE, "tests", "test_*.py")):
        with open(fichier, encoding="utf-8") as f:
            total += len(re.findall(r"^    def test_", f.read(), re.M))
    return total


# ---------------------------------------------------------------------------
# Impression en PDF par Chrome ou Edge
# ---------------------------------------------------------------------------

def imprimer(navigateur, source_html, sortie_pdf):
    subprocess.run([navigateur, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                    "--generate-pdf-document-outline", "--print-to-pdf=" + sortie_pdf,
                    "file:///" + source_html.replace("\\", "/")],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def pages_des_ancres(chemin_pdf):
    """Lit dans le PDF la page de chaque titre (dictionnaire /Dests écrit par Chrome)."""
    with open(chemin_pdf, "rb") as f:
        donnees = f.read()
    objets = {int(m.group(1)): m.group(2) for m in re.finditer(rb"(\d+) 0 obj(.*?)endobj", donnees, re.S)}
    catalogue = next(o for o in objets.values() if b"/Type /Catalog" in o)
    ordre = []

    def parcourir(num):
        if re.search(rb"/Type\s*/Pages\b", objets[num]):
            for enfant in re.findall(rb"(\d+) 0 R", re.search(rb"/Kids\s*\[([^\]]*)\]", objets[num]).group(1)):
                parcourir(int(enfant))
        else:
            ordre.append(num)

    parcourir(int(re.search(rb"/Pages (\d+) 0 R", catalogue).group(1)))
    dests = objets[int(re.search(rb"/Dests (\d+) 0 R", catalogue).group(1))]
    return {nom.decode(): ordre.index(int(page)) + 1
            for nom, page in re.findall(rb"/([^\s/\[\]<>]+)\s*\[(\d+) 0 R", dests)}


def main():
    document = Document()
    try:
        textes = []
        for chemin in sorted(glob.glob(os.path.join(DOCS, "source", "*.md"))):
            with open(chemin, encoding="utf-8") as f:
                textes.append(document.convertir(f.read()))
        if document.erreurs:
            print("Explications à corriger :\n  " + "\n  ".join(document.erreurs))
            return 1
        corps = "\n".join(textes)
        for k, (attente, finir) in enumerate(document.attentes):
            corps = corps.replace("\x01%d\x01" % k, finir(attente.result()))
    finally:
        shutil.rmtree(document.temporaire, ignore_errors=True)
    oublis = document.verifier_couverture()
    print("Fonctions, classes et méthodes : " + ("toutes expliquées." if not oublis
                                                 else "OUBLIS\n  " + "\n  ".join(oublis)))
    corps, entrees = numeroter(corps)
    with open(os.path.join(DOCS, "source", "style.css"), encoding="utf-8") as f:
        style = f.read()
    with open(os.path.join(DOCS, "source", "couverture.html"), encoding="utf-8") as f:
        couverture = f.read()
    for nom, valeur in (("tests", compter_tests()), ("extraits", document.nb_extraits),
                        ("explications", document.nb_explications), ("exemples", document.nb_exemples)):
        couverture = couverture.replace("{%s}" % nom, str(valeur))

    def ecrire(pages):
        with open(sortie_html, "w", encoding="utf-8") as f:
            f.write('<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>VeriVote-GS15 - Comprendre '
                    'le projet et le code</title><style>%s</style></head><body>%s%s%s</body></html>'
                    % (style, couverture, sommaire(entrees, pages), corps))

    sortie_html = os.path.join(DOCS, "Documentation_VeriVote.html")
    sortie_pdf = os.path.join(DOCS, "Documentation_VeriVote.pdf")
    ecrire({})
    navigateur = next((n for n in NAVIGATEURS if os.path.exists(n)), None)
    if navigateur is None:
        print("Chrome/Edge introuvable : ouvrez %s et imprimez-le en PDF." % sortie_html)
        return 1
    imprimer(navigateur, sortie_html, sortie_pdf)           # 1re fois : pour connaître les pages
    pages = pages_des_ancres(sortie_pdf)
    ecrire(pages)
    imprimer(navigateur, sortie_html, sortie_pdf)           # 2e fois : avec le sommaire complet
    if pages_des_ancres(sortie_pdf) != pages:
        print("ATTENTION : la pagination a changé entre les deux impressions.")
    print("%d extraits, %d explications, %d exemples exécutés" % (
        document.nb_extraits, document.nb_explications, document.nb_exemples))
    print("PDF : " + sortie_pdf)
    return 1 if oublis else 0


if __name__ == "__main__":
    sys.exit(main())
