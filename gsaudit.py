"""
gsaudit - l'outil d'audit de l'observateur (phase 6 du sujet).

    python gsaudit.py --dossier data

C'est un simple raccourci vers : python -m verivote audit
"""

import sys

from verivote.__main__ import main

if __name__ == "__main__":
    sys.exit(main(["audit"] + sys.argv[1:]))
