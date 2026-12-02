"""
Generateur de la documentation PDF (docs/Documentation_VeriVote.pdf).

Les textes explicatifs sont dans docs/source/*.html (assembles dans l'ordre alphabetique).
Les extraits de code y sont designes par des marqueurs remplaces au moment de la generation,
ce qui garantit que le code montre dans le PDF est EXACTEMENT celui du projet :

    <!--CODE fichier.py nom-->          fonction, classe ou Classe.methode
    <!--CONST fichier.py NOM1,NOM2-->   affectations de niveau module

Le script verifie aussi que CHAQUE fonction / classe / methode du projet est expliquee
(liste des oublis affichee), puis convertit le HTML en PDF avec Chrome/Edge en mode headless.

    python docs/generer_documentation.py
"""

import ast
import glob
import html
import keyword
import os
import re
import subprocess
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(RACINE, "docs")
FICHIERS = ["libgs15.py", "verivote/formats.py", "verivote/protocole.py", "verivote/audit.py",
            "verivote/simulation.py", "verivote/__main__.py", "verivote/__init__.py",
            "attaques/attaque1_nonce_dsa.py", "attaques/attaque2_anniversaires.py",
            "attaques/attaque3_graine_faible.py", "attaques/attaque4_bordereau.py",
            "attaques/attaque5_rabin_sans_reduction.py"]
NAVIGATEURS = [r"C:\Program Files\Google\Chrome\Application\chrome.exe",
               r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
               "/usr/bin/google-chrome", "/usr/bin/chromium"]


def charger_sources():
    sources = {}
    for f in FICHIERS:
        with open(os.path.join(RACINE, f), encoding="utf-8") as fh:
            texte = fh.read()
        sources[f] = (texte.splitlines(), ast.parse(texte))
    return sources


def objets_definis(arbre):
    """Noms des fonctions, classes et methodes (Classe.methode) d'un module."""
    noms = []
    for noeud in arbre.body:
        if isinstance(noeud, (ast.FunctionDef, ast.ClassDef)):
            noms.append(noeud.name)
        if isinstance(noeud, ast.ClassDef):
            for sous in noeud.body:
                if isinstance(sous, ast.FunctionDef):
                    noms.append("%s.%s" % (noeud.name, sous.name))
    return noms


def trouver(arbre, nom):
    parties = nom.split(".")
    noeuds = arbre.body
    trouve = None
    for partie in parties:
        trouve = next((n for n in noeuds if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name == partie), None)
        if trouve is None:
            raise KeyError(nom)
        noeuds = trouve.body
    debut = trouve.lineno
    if trouve.decorator_list:
        debut = trouve.decorator_list[0].lineno
    return debut, trouve.end_lineno


def trouver_constantes(arbre, noms):
    plages = []
    for noeud in arbre.body:
        if isinstance(noeud, ast.Assign):
            cibles = [t.id for t in noeud.targets if isinstance(t, ast.Name)]
            if any(c in noms for c in cibles):
                plages.append((noeud.lineno, noeud.end_lineno))
    if not plages:
        raise KeyError(",".join(noms))
    return plages


MOTS_CLES = set(keyword.kwlist)


def colorer_ligne(ligne, dans_docstring):
    """Coloration minimale : docstrings, commentaires, chaines, mots-cles."""
    if dans_docstring or ligne.strip().startswith(('"""', "'''")):
        nb = ligne.count('"""') + ligne.count("'''")
        nouveau = dans_docstring
        if dans_docstring:
            nouveau = nb % 2 == 0
        else:
            nouveau = nb % 2 == 1
        return '<span class="doc">%s</span>' % html.escape(ligne), nouveau
    # separation code / commentaire (en ignorant un # place dans une chaine)
    code, commentaire, guillemet = ligne, "", None
    for i, c in enumerate(ligne):
        if guillemet:
            if c == guillemet:
                guillemet = None
        elif c in "\"'":
            guillemet = c
        elif c == "#":
            code, commentaire = ligne[:i], ligne[i:]
            break
    morceaux = re.split(r'("[^"]*"|\'[^\']*\'|\b\w+\b)', code)
    sortie = []
    for m in morceaux:
        if not m:
            continue
        if m[0] in "\"'":
            sortie.append('<span class="str">%s</span>' % html.escape(m))
        elif m in MOTS_CLES:
            sortie.append('<span class="kw">%s</span>' % html.escape(m))
        else:
            sortie.append(html.escape(m))
    if commentaire:
        sortie.append('<span class="com">%s</span>' % html.escape(commentaire))
    return "".join(sortie), False


LIGNES_BLOC_COURT = 32     # un extrait plus court n'est jamais coupe entre deux pages


def rendre_code(fichier, lignes, plages, objet):
    corps, dans_doc = [], False
    for k, (a, b) in enumerate(plages):
        if k:
            corps.append('<span class="sep">   ...</span>')
        for n in range(a, b + 1):
            texte, dans_doc = colorer_ligne(lignes[n - 1], dans_doc)
            corps.append('<span class="ln">%4d</span> %s' % (n, texte))
    plage_txt = ", ".join("%d-%d" % p if p[0] != p[1] else "%d" % p[0] for p in plages)
    titre = '<span>%s</span><span class="objet">%s</span><span class="lignes">lignes %s</span>' % (
        fichier, html.escape(objet), plage_txt)
    classe = "code court" if len(corps) <= LIGNES_BLOC_COURT else "code"
    return '<div class="%s"><div class="codetitre">%s</div><pre>%s</pre></div>' % (classe, titre, "\n".join(corps))


def compter_tests():
    """Nombre de methodes test_* dans tests/*.py (affiche sur la couverture)."""
    total = 0
    for f in glob.glob(os.path.join(RACINE, "tests", "test_*.py")):
        with open(f, encoding="utf-8") as fh:
            arbre = ast.parse(fh.read())
        total += sum(1 for n in ast.walk(arbre) if isinstance(n, ast.FunctionDef) and n.name.startswith("test"))
    return total


def numeroter_titres(document):
    """Donne un ancre (s01, s02...) a chaque <h1>/<h2>, met le numero en valeur, et renvoie la liste
    (niveau, ancre, numero, titre) qui sert a construire le sommaire."""
    entrees = []

    def remplacer(m):
        niveau, contenu = m.group(1), m.group(2).strip()
        num = re.match(r"(\d+(?:\.\d+)?)\.?\s+(.*)$", contenu, re.S)
        numero, titre = (num.group(1), num.group(2)) if num else ("", contenu)
        ancre = "s%02d" % (len(entrees) + 1)
        entrees.append((int(niveau), ancre, numero, titre))
        if numero:
            return '<h%s id="%s"><span class="num">%s</span> <span>%s</span></h%s>' % (niveau, ancre, numero, titre, niveau)
        return '<h%s id="%s">%s</h%s>' % (niveau, ancre, titre, niveau)

    return re.sub(r"<h([12])>(.*?)</h\1>", remplacer, document, flags=re.S), entrees


def construire_sommaire(entrees, pages):
    lignes = ['<section class="sommaire"><h2 class="titre-sommaire">Sommaire</h2>']
    for niveau, ancre, numero, titre in entrees:
        lignes.append('<a class="n%d" href="#%s"><span class="num">%s</span><span>%s</span>'
                      '<span class="pts"></span><span class="pg">%s</span></a>'
                      % (niveau, ancre, numero, titre, pages.get(ancre, "")))
    lignes.append("</section>")
    return "\n".join(lignes)


def assembler(pages=None):
    """Construit le HTML complet. `pages` associe chaque ancre de titre a son numero de page
    (connu seulement apres une premiere impression) ; sans lui, le sommaire est sans numeros."""
    sources = charger_sources()
    parties = sorted(glob.glob(os.path.join(DOCS, "source", "*.html")))
    with open(parties[0], encoding="utf-8") as f:
        document = f.read()
    for p in parties[1:]:
        with open(p, encoding="utf-8") as f:
            document = document.replace("<!--SUITE-->", f.read() + "\n<!--SUITE-->", 1)
    references = set()

    def remplacer_code(m):
        fichier, nom = m.group(1), m.group(2)
        lignes, arbre = sources[fichier]
        references.add((fichier, nom))
        return rendre_code(fichier, lignes, [trouver(arbre, nom)], nom)

    def remplacer_const(m):
        fichier, noms = m.group(1), m.group(2).split(",")
        lignes, arbre = sources[fichier]
        return rendre_code(fichier, lignes, trouver_constantes(arbre, noms), ", ".join(noms))

    document = re.sub(r"<!--CODE (\S+) (\S+)-->", remplacer_code, document)
    document = re.sub(r"<!--CONST (\S+) (\S+)-->", remplacer_const, document)
    document = document.replace("<!--SUITE-->", "")

    # Titres numerotes + sommaire, puis chiffres de la couverture
    document, entrees = numeroter_titres(document)
    document = document.replace("<!--SOMMAIRE-->", construire_sommaire(entrees, pages or {}))
    document = document.replace("<!--STAT tests-->", str(compter_tests()))
    document = document.replace("<!--STAT extraits-->", str(document.count('<div class="codetitre">')))

    # Controle de couverture : chaque classe, methode et fonction doit etre expliquee
    oublis = []
    for fichier, (_, arbre) in sources.items():
        for nom in objets_definis(arbre):
            classe = nom.split(".")[0]
            methode_citee = any(f == fichier and n.startswith(nom + ".") for f, n in references)
            if (fichier, nom) not in references and (fichier, classe) not in references and not methode_citee:
                oublis.append("%s:%s" % (fichier, nom))
    return document, oublis


def imprimer_pdf(navigateur, source_html, sortie_pdf):
    """Impression par Chrome/Edge headless ; --generate-pdf-document-outline cree les signets du PDF."""
    subprocess.run([navigateur, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                    "--generate-pdf-document-outline", "--print-to-pdf=" + sortie_pdf,
                    "file:///" + source_html.replace("\\", "/")],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def pages_des_ancres(chemin_pdf):
    """Lit dans le PDF produit par Chrome la page de chaque ancre HTML (destinations nommees /Dests).
    Pages : arbre /Pages -> /Kids parcouru dans l'ordre ; ancres : dictionnaire << /s01 [n 0 R /XYZ ...] >>."""
    with open(chemin_pdf, "rb") as f:
        donnees = f.read()
    objets = {int(m.group(1)): m.group(2)
              for m in re.finditer(rb"(\d+) 0 obj(.*?)endobj", donnees, re.S)}
    catalogue = next(o for o in objets.values() if b"/Type /Catalog" in o)
    ordre = []

    def parcourir(num):
        corps = objets[num]
        if re.search(rb"/Type\s*/Pages\b", corps):
            kids = re.search(rb"/Kids\s*\[([^\]]*)\]", corps).group(1)
            for k in re.findall(rb"(\d+) 0 R", kids):
                parcourir(int(k))
        else:
            ordre.append(num)

    parcourir(int(re.search(rb"/Pages (\d+) 0 R", catalogue).group(1)))
    numero_page = {num: i + 1 for i, num in enumerate(ordre)}
    dests = objets[int(re.search(rb"/Dests (\d+) 0 R", catalogue).group(1))]
    return {nom.decode(): numero_page[int(page)]
            for nom, page in re.findall(rb"/([^\s/\[\]<>]+)\s*\[(\d+) 0 R", dests)}


def main():
    document, oublis = assembler()
    if oublis:
        print("ATTENTION, blocs non expliques :\n  " + "\n  ".join(oublis))
    else:
        print("Couverture : toutes les fonctions, classes et methodes sont expliquees.")
    sortie_html = os.path.join(DOCS, "Documentation_VeriVote.html")
    sortie_pdf = os.path.join(DOCS, "Documentation_VeriVote.pdf")
    with open(sortie_html, "w", encoding="utf-8") as f:
        f.write(document)
    navigateur = next((n for n in NAVIGATEURS if os.path.exists(n)), None)
    if navigateur is None:
        print("Chrome/Edge introuvable : ouvrez %s et imprimez-le en PDF." % sortie_html)
        return 1
    # 1re impression : on y lit la page de chaque titre ; 2e impression : sommaire avec numeros de page.
    # Les numeros n'occupent pas plus de place que les cases vides, donc la pagination ne bouge pas.
    imprimer_pdf(navigateur, sortie_html, sortie_pdf)
    try:
        pages = pages_des_ancres(sortie_pdf)
    except (StopIteration, AttributeError, KeyError) as e:
        print("Numeros de page du sommaire indisponibles (%r) : sommaire sans numeros." % e)
    else:
        document, _ = assembler(pages)
        with open(sortie_html, "w", encoding="utf-8") as f:
            f.write(document)
        imprimer_pdf(navigateur, sortie_html, sortie_pdf)
        if pages_des_ancres(sortie_pdf) != pages:
            print("ATTENTION : la pagination a change entre les deux passes, sommaire a verifier.")
    print("PDF genere : %s" % sortie_pdf)
    return 0


if __name__ == "__main__":
    sys.exit(main())
