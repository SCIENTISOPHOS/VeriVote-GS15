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


def rendre_code(fichier, lignes, plages):
    corps, dans_doc = [], False
    for k, (a, b) in enumerate(plages):
        if k:
            corps.append('<span class="sep">   ...</span>')
        for n in range(a, b + 1):
            texte, dans_doc = colorer_ligne(lignes[n - 1], dans_doc)
            corps.append('<span class="ln">%4d</span> %s' % (n, texte))
    titre = "%s, lignes %s" % (fichier, ", ".join("%d-%d" % p if p[0] != p[1] else "%d" % p[0] for p in plages))
    return '<div class="code"><div class="codetitre">%s</div><pre>%s</pre></div>' % (titre, "\n".join(corps))


def assembler():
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
        return rendre_code(fichier, lignes, [trouver(arbre, nom)])

    def remplacer_const(m):
        fichier, noms = m.group(1), m.group(2).split(",")
        lignes, arbre = sources[fichier]
        return rendre_code(fichier, lignes, trouver_constantes(arbre, noms))

    document = re.sub(r"<!--CODE (\S+) (\S+)-->", remplacer_code, document)
    document = re.sub(r"<!--CONST (\S+) (\S+)-->", remplacer_const, document)
    document = document.replace("<!--SUITE-->", "")

    # Controle de couverture : chaque classe, methode et fonction doit etre expliquee
    oublis = []
    for fichier, (_, arbre) in sources.items():
        for nom in objets_definis(arbre):
            classe = nom.split(".")[0]
            methode_citee = any(f == fichier and n.startswith(nom + ".") for f, n in references)
            if (fichier, nom) not in references and (fichier, classe) not in references and not methode_citee:
                oublis.append("%s:%s" % (fichier, nom))
    return document, oublis


def main():
    document, oublis = assembler()
    sortie_html = os.path.join(DOCS, "Documentation_VeriVote.html")
    with open(sortie_html, "w", encoding="utf-8") as f:
        f.write(document)
    if oublis:
        print("ATTENTION, blocs non expliques :\n  " + "\n  ".join(oublis))
    else:
        print("Couverture : toutes les fonctions, classes et methodes sont expliquees.")
    navigateur = next((n for n in NAVIGATEURS if os.path.exists(n)), None)
    if navigateur is None:
        print("Chrome/Edge introuvable : ouvrez %s et imprimez-le en PDF." % sortie_html)
        return 1
    sortie_pdf = os.path.join(DOCS, "Documentation_VeriVote.pdf")
    subprocess.run([navigateur, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                    "--print-to-pdf=" + sortie_pdf, "file:///" + sortie_html.replace("\\", "/")],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print("PDF genere : %s" % sortie_pdf)
    return 0


if __name__ == "__main__":
    sys.exit(main())
